//! The full walk of a DEX file: every disagreement `parse` does not see.
//!
//! [`Dex::audit`] reads every item once and pushes a [`Note`](crate::note::Note)
//! for each place where the file disagrees with itself or with what ART's
//! verifier requires: stored digests, the order of the id tables, indices
//! past their tables, class definitions out of order or repeated, code
//! clamped or with try ranges and handlers outside it, strings that are not
//! valid MUTF-8 of their declared length, and sections that overlap, leave
//! gaps, or are misaligned.
//!
//! Sources: `art/libdexfile/dex/dex_file_verifier.cc` (`CheckHeader`,
//! `CheckMap`, `CheckIntraSection`, `CheckInterStringIdItem`,
//! `CheckInterTypeIdItem`, `CheckInterProtoIdItem`, `CheckInterFieldIdItem`,
//! `CheckInterMethodIdItem`, `CheckInterClassDefItem`, `CheckIntraCodeItem`),
//! `utf-inl.h` (`CompareModifiedUtf8ToModifiedUtf8AsUtf16CodePointValues`).
//!
//! The walk allocates nothing: the per-type bitmaps it needs are fixed arrays
//! of 65,536 bits (type ids are 16-bit in every place that references them).
//!
//! # Cost
//!
//! Every section's items are read once, through the map, so items shared by
//! many references (code bodies, type lists, strings) are checked once. Three
//! checks are per reference by nature, as in ART's verifier: each class's
//! interfaces are walked for the class order rule, each prototype's parameter
//! list is compared with the previous prototype's for the id order rule, and
//! each string id's data is compared with the next one's. On a hostile file
//! whose ids share long lists those walks add up to the lists' lengths times
//! their references, so all three draw on one budget,
//! [`Limits::audit_steps`](crate::limits::Limits::audit_steps): past it they
//! stop and a [`NoteKind::AuditIncomplete`] note says which one stopped
//! first. The cost is the file size plus at most that budget. The class
//! order rule reports one note per class, at the first supertype out of order.

use core::cmp::Ordering;

use crate::{
    dalvik::{
        Instruction, Opcode, decode,
        payload::{Payload, payload},
    },
    error::Error,
    limits::Limits,
    note::{NoteKind, Notes},
    reader::{bytes_at, u32_at},
};

use super::{
    Dex,
    annotation::{AnnotationItem, AnnotationsDirectory},
    class::ClassData,
    code::CodeItem,
    debug::DebugInfo,
    ids::{StringIdx, TypeIdx, TypeList},
    map::{ItemType, Seam, SeamKind, Section},
    mutf8::DexStr,
    value::EncodedArray,
};

/// A bitmap over the 65,536 possible 16-bit type indices.
struct TypeBits([u64; 1024]);

/// The first DEX version whose classes must follow their supertypes
/// defined in the same file.
///
/// Source: `art/libdexfile/dex/dex_file.h`,
/// `kClassDefinitionOrderEnforcedVersion`; `dex_file_verifier.cc`,
/// `CheckInterClassDefItem`.
const CLASS_ORDER_VERSION: u16 = 37;
impl TypeBits {
    /// Returns an empty bitmap.
    fn new() -> Self {
        TypeBits([0; 1024])
    }

    /// Sets bit `t`; returns whether it was set before.
    fn insert(&mut self, t: TypeIdx) -> bool {
        let (w, b) = Self::at(t);
        match self.0.get_mut(w) {
            Some(word) => {
                let was = *word & b != 0;
                *word |= b;
                was
            }
            None => false,
        }
    }

    /// Returns whether bit `t` is set.
    fn contains(&self, t: TypeIdx) -> bool {
        let (w, b) = Self::at(t);
        self.0.get(w).is_some_and(|word| word & b != 0)
    }

    /// Returns the word and the mask of `t`.
    fn at(t: TypeIdx) -> (usize, u64) {
        let i = t.get() & 0xffff;
        (usize::try_from(i / 64).unwrap_or(0), 1_u64 << (i % 64))
    }
}

/// The list elements left for the audit's per-reference checks
/// ([`Limits::audit_steps`]).
struct Steps {
    /// Elements left.
    left: u64,
    /// The limit, for the note.
    limit: u64,
    /// Whether the limit was reached and noted.
    spent: bool,
}

impl Steps {
    /// Returns the steps `limits` allow.
    fn new(limits: &Limits) -> Self {
        Steps {
            left: limits.audit_steps,
            limit: limits.audit_steps,
            spent: false,
        }
    }

    /// Spends one step; when none is left, notes it once (for `check`, at
    /// `offset`) and returns `false`.
    fn take(&mut self, notes: &mut Notes, check: u64, offset: usize) -> bool {
        if self.left > 0 {
            self.left = self.left.saturating_sub(1);
            return true;
        }
        if !self.spent {
            self.spent = true;
            notes.add(NoteKind::AuditIncomplete, offset, self.limit, check);
        }
        false
    }
}

/// Compares two sequences element by element, one step each, as `cmp`
/// does; `None` when the steps run out first.
fn compare_bounded<T: Ord>(
    a: impl Iterator<Item = T>,
    mut b: impl Iterator<Item = T>,
    steps: &mut Steps,
    notes: &mut Notes,
    check: u64,
    offset: usize,
) -> Option<Ordering> {
    for x in a {
        if !steps.take(notes, check, offset) {
            return None;
        }
        match b.next() {
            None => return Some(Ordering::Greater),
            Some(y) => match x.cmp(&y) {
                Ordering::Equal => {}
                other => return Some(other),
            },
        }
    }
    Some(if b.next().is_some() {
        Ordering::Less
    } else {
        Ordering::Equal
    })
}

/// Returns the first eight bytes of a SHA-1 as a big-endian number, for a
/// note's declared and actual values.
fn sha_prefix(d: &[u8; 20]) -> u64 {
    d.iter()
        .take(8)
        .fold(0, |acc, &b| (acc << 8) | u64::from(b))
}

/// Rounds `v` up to a multiple of `align` (a power of two).
fn align_up(v: usize, align: usize) -> usize {
    let mask = align.saturating_sub(1);
    v.saturating_add(mask) & !mask
}

impl<'a> Dex<'a> {
    /// Walks the whole file once and pushes every disagreement into `notes`.
    ///
    /// The skeleton's notes (those [`Dex::parse_with`] returns) are not
    /// repeated. The walk is linear in the file, plus at most
    /// `limits.audit_steps` for the checks made per reference (see the
    /// module's Cost), with nesting bounded by `limits.value_depth`; items
    /// that cannot be read at all are skipped
    /// (their accessors return the error).
    ///
    /// Returns the sections the walk placed, as [`Dex::sections`] returns
    /// them, so a caller reading their extents walks the file once.
    pub fn audit(&self, limits: &Limits, notes: &mut Notes) -> Vec<Section> {
        let mut steps = Steps::new(limits);
        self.audit_digests(notes);
        self.audit_strings(&mut steps, notes);
        self.audit_ids(&mut steps, notes);
        self.audit_classes(&mut steps, notes);
        self.audit_sections(limits, notes)
    }

    /// Notes stored checksum and signature that differ from the computed ones.
    fn audit_digests(&self, notes: &mut Notes) {
        let h = self.header;
        let at = h.offset();
        let computed = self.computed_checksum();
        if computed != h.checksum() {
            notes.add(
                NoteKind::ChecksumMismatch,
                at.saturating_add(8),
                u64::from(h.checksum()),
                u64::from(computed),
            );
        }
        let signature = self.computed_signature();
        if signature != h.signature() {
            notes.add(
                NoteKind::SignatureMismatch,
                at.saturating_add(12),
                sha_prefix(&h.signature()),
                sha_prefix(&signature),
            );
        }
    }

    /// Notes strings that break the verifier's rules, and string ids out of order.
    fn audit_strings(&self, steps: &mut Steps, notes: &mut Notes) {
        let mut prev: Option<DexStr<'a>> = None;
        for (i, id) in self.strings().iter().enumerate() {
            let idx = StringIdx(u32::try_from(i).unwrap_or(u32::MAX));
            let Ok(s) = self.string(idx) else {
                notes.add(
                    NoteKind::IndexOutOfRange,
                    self.data_start.saturating_add(id.offset()),
                    u64::from(id.string_data_off()),
                    self.data.len() as u64,
                );
                prev = None;
                continue;
            };
            if s.check().is_err() {
                notes.add(
                    NoteKind::StringDataInvalid,
                    self.data_start.saturating_add(s.offset()),
                    u64::from(s.declared_utf16_len()),
                    s.utf16_len() as u64,
                );
            }
            let at = self.data_start.saturating_add(id.offset());
            if let Some(p) = prev
                && compare_bounded(p.chars(), s.chars(), steps, notes, 1, at)
                    .is_some_and(|o| o != Ordering::Less)
            {
                notes.add(
                    NoteKind::IdsUnsorted,
                    self.data_start.saturating_add(id.offset()),
                    u64::from(ItemType::StringId.code()),
                    i as u64,
                );
            }
            prev = Some(s);
        }
    }

    /// Notes an index stored at `offset` that is not below `count`.
    fn check_index(&self, notes: &mut Notes, offset: usize, index: u32, count: usize) {
        if usize::try_from(index).map_or(true, |i| i >= count) {
            notes.add(
                NoteKind::IndexOutOfRange,
                self.data_start.saturating_add(offset),
                u64::from(index),
                count as u64,
            );
        }
    }

    /// Notes an id table entry out of order.
    fn unsorted(&self, notes: &mut Notes, kind: ItemType, offset: usize, position: usize) {
        notes.add(
            NoteKind::IdsUnsorted,
            self.data_start.saturating_add(offset),
            u64::from(kind.code()),
            position as u64,
        );
    }

    /// Notes indices past their tables and id tables out of order.
    fn audit_ids(&self, steps: &mut Steps, notes: &mut Notes) {
        let strings = self.strings().len();
        let types = self.types().len();
        let protos = self.protos().len();

        let mut prev: Option<u32> = None;
        for (i, t) in self.types().iter().enumerate() {
            let d = t.descriptor_idx().get();
            self.check_index(notes, t.offset(), d, strings);
            if prev.is_some_and(|p| p >= d) {
                self.unsorted(notes, ItemType::TypeId, t.offset(), i);
            }
            prev = Some(d);
        }

        let mut prev: Option<(u32, TypeList<'a>)> = None;
        for (i, p) in self.protos().iter().enumerate() {
            self.check_index(notes, p.offset(), p.shorty_idx().get(), strings);
            self.check_index(
                notes,
                p.offset().saturating_add(4),
                p.return_type_idx().get(),
                types,
            );
            // The list's own indices are checked once, in the type list
            // section walk; lists are shared between prototypes.
            let params = self.type_list(p.parameters_off()).ok();
            if let (Some((prev_ret, prev_params)), Some(cur)) = (prev, params) {
                let ret = p.return_type_idx().get();
                let out_of_order = match prev_ret.cmp(&ret) {
                    Ordering::Greater => true,
                    Ordering::Less => false,
                    Ordering::Equal => compare_bounded(
                        prev_params.iter(),
                        cur.iter(),
                        steps,
                        notes,
                        2,
                        self.data_start.saturating_add(p.offset()),
                    )
                    .is_some_and(|o| o != Ordering::Less),
                };
                if out_of_order {
                    self.unsorted(notes, ItemType::ProtoId, p.offset(), i);
                }
            }
            prev = params.map(|l| (p.return_type_idx().get(), l));
        }

        let mut prev: Option<(u32, u32, u32)> = None;
        for (i, f) in self.fields().iter().enumerate() {
            self.check_index(notes, f.offset(), f.class_idx().get(), types);
            self.check_index(
                notes,
                f.offset().saturating_add(2),
                f.type_idx().get(),
                types,
            );
            self.check_index(
                notes,
                f.offset().saturating_add(4),
                f.name_idx().get(),
                strings,
            );
            let key = (f.class_idx().get(), f.name_idx().get(), f.type_idx().get());
            if prev.is_some_and(|p| p >= key) {
                self.unsorted(notes, ItemType::FieldId, f.offset(), i);
            }
            prev = Some(key);
        }

        let mut prev: Option<(u32, u32, u32)> = None;
        for (i, m) in self.methods().iter().enumerate() {
            self.check_index(notes, m.offset(), m.class_idx().get(), types);
            self.check_index(
                notes,
                m.offset().saturating_add(2),
                m.proto_idx().get(),
                protos,
            );
            self.check_index(
                notes,
                m.offset().saturating_add(4),
                m.name_idx().get(),
                strings,
            );
            let key = (m.class_idx().get(), m.name_idx().get(), m.proto_idx().get());
            if prev.is_some_and(|p| p >= key) {
                self.unsorted(notes, ItemType::MethodId, m.offset(), i);
            }
            prev = Some(key);
        }
    }

    /// Notes class definitions repeated or before their supertypes, and bad
    /// indices in them.
    fn audit_classes(&self, steps: &mut Steps, notes: &mut Notes) {
        let types = self.types().len();
        let strings = self.strings().len();
        let mut all = TypeBits::new();
        for c in self.class_defs() {
            all.insert(c.class_idx());
        }
        let mut seen = TypeBits::new();
        for class in self.classes() {
            let def = class.def();
            let at = def.offset();
            self.check_index(notes, at, def.class_idx().get(), types);
            if let Some(s) = def.superclass_idx() {
                self.check_index(notes, at.saturating_add(8), s.get(), types);
            }
            if let Some(s) = def.source_file_idx() {
                self.check_index(notes, at.saturating_add(16), s.get(), strings);
            }
            // A supertype this file defines must be defined earlier, from
            // version 037 (ART checks no order below it); checked before the
            // class itself is marked, so a class naming itself is reported
            // too.
            let ordered = self.version().number() >= CLASS_ORDER_VERSION;
            let superclass = def.superclass_idx().filter(|_| ordered);
            let interfaces = class.interfaces().ok();
            let supers = superclass
                .into_iter()
                .chain(interfaces.iter().filter(|_| ordered).flat_map(|l| l.iter()));
            // One note per class, at the first supertype out of order (ART
            // stops at its first error); the list's indices are checked once
            // in the type list section walk.
            let class_at = self.data_start.saturating_add(at);
            let late = supers
                .into_iter()
                .take_while(|_| steps.take(notes, 3, class_at))
                .find(|&s| all.contains(s) && !seen.contains(s));
            if let Some(s) = late {
                notes.add(
                    NoteKind::ClassDefOrder,
                    self.data_start.saturating_add(at),
                    u64::from(def.class_idx().get()),
                    u64::from(s.get()),
                );
            }
            if seen.insert(def.class_idx()) {
                notes.add(
                    NoteKind::DuplicateClassDef,
                    self.data_start.saturating_add(at),
                    u64::from(def.class_idx().get()),
                    0,
                );
            }
        }
    }

    /// Notes the instructions of a code item: unused opcodes, the last one
    /// truncated, branch and switch targets outside the code, payloads
    /// outside it, misaligned, of the wrong kind, or reached as code.
    fn audit_instructions(&self, code: &CodeItem<'a>, notes: &mut Notes) {
        let units = code.insns();
        let len = units.len() as i64;
        let file = |pc: u32| {
            self.data_start
                .saturating_add(code.insns_offset())
                .saturating_add(usize::try_from(pc).unwrap_or(usize::MAX).saturating_mul(2))
        };
        let is_payload_at = |t: i64| {
            u32::try_from(t)
                .ok()
                .and_then(|t| decode(units, t).ok())
                .is_some_and(|i| i.is_payload())
        };
        // Whether control can arrive at the next instruction by falling
        // through; the method's entry is reached.
        let mut falls_through = true;
        let mut pc = 0_u32;
        for insn in code.instructions() {
            let insn = match insn {
                Ok(i) => i,
                Err(_) => {
                    // The sweep stops at the instruction that runs past the end.
                    notes.add(
                        NoteKind::TruncatedInstruction,
                        file(pc),
                        u64::from(pc),
                        len as u64,
                    );
                    break;
                }
            };
            pc = insn.next_offset();
            let at = file(insn.offset);
            if insn.is_payload() {
                if falls_through {
                    notes.add(
                        NoteKind::PayloadReachedAsCode,
                        at,
                        u64::from(insn.offset),
                        0,
                    );
                }
                falls_through = false;
                continue;
            }
            if insn.opcode.is_unused() {
                notes.add(NoteKind::UnusedOpcode, at, u64::from(insn.opcode.byte()), 0);
            }
            let flow = insn.flow();
            // A nop spacer (D8 aligns payloads with one) passes on the state
            // of the instruction before it: after a goto it is never executed.
            if insn.opcode != Opcode::Nop {
                falls_through = flow.can_continue;
            }
            if let Some(t) = insn.branch_target() {
                if !(0..len).contains(&t) {
                    notes.add(NoteKind::TargetOutsideCode, at, t as u64, len as u64);
                } else if is_payload_at(t) {
                    notes.add(NoteKind::PayloadReachedAsCode, at, t as u64, 0);
                }
            }
            if let Some(p) = insn.payload_offset() {
                if !(0..len).contains(&p) {
                    notes.add(NoteKind::PayloadOutsideCode, at, p as u64, len as u64);
                    continue;
                }
                let byte_at = file(u32::try_from(p).unwrap_or(u32::MAX));
                if byte_at % 4 != 0 {
                    notes.add(NoteKind::PayloadMisaligned, at, byte_at as u64, 4);
                }
                match payload(units, &insn) {
                    Err(Error::Malformed { .. }) => {
                        notes.add(NoteKind::PayloadIdentDiffers, at, p as u64, 0);
                    }
                    Err(_) => notes.add(NoteKind::PayloadOutsideCode, at, p as u64, len as u64),
                    Ok(Payload::PackedSwitch(s)) => {
                        for t in s.targets() {
                            self.check_case(notes, at, &insn, t, len);
                        }
                    }
                    Ok(Payload::SparseSwitch(s)) => {
                        for t in s.targets() {
                            self.check_case(notes, at, &insn, t, len);
                        }
                    }
                    Ok(Payload::FillArrayData(_)) => {}
                }
            }
        }
    }

    /// Notes a switch case target outside the code.
    fn check_case(&self, notes: &mut Notes, at: usize, insn: &Instruction, rel: i32, len: i64) {
        let t = i64::from(insn.offset).saturating_add(i64::from(rel));
        if !(0..len).contains(&t) {
            notes.add(NoteKind::TargetOutsideCode, at, t as u64, len as u64);
        }
    }

    /// Notes a code item clamped, and try ranges and handlers outside it.
    fn audit_code(&self, code: &CodeItem<'a>, notes: &mut Notes) {
        self.audit_instructions(code, notes);
        let len = code.insns().len() as u64;
        let at = self.data_start.saturating_add(code.offset());
        if code.is_clamped() {
            notes.add(
                NoteKind::InsnsSizeClamped,
                at.saturating_add(12),
                u64::from(code.declared_insns_size()),
                len,
            );
        }
        for t in code.tries() {
            if t.end_addr() > len {
                notes.add(
                    NoteKind::TryOutsideCode,
                    self.data_start.saturating_add(t.offset()),
                    t.end_addr(),
                    len,
                );
            }
            let Ok(handler) = code.handler_at(t.handler_off()) else {
                notes.add(
                    NoteKind::HandlerOutsideCode,
                    self.data_start.saturating_add(t.offset()).saturating_add(6),
                    u64::from(t.handler_off()),
                    0,
                );
                continue;
            };
            let all = handler.catch_all().ok().flatten();
            for addr in handler.pairs().flatten().map(|p| p.addr).chain(all) {
                if u64::from(addr) >= len {
                    notes.add(
                        NoteKind::HandlerOutsideCode,
                        self.data_start.saturating_add(handler.offset()),
                        u64::from(addr),
                        len,
                    );
                }
            }
        }
    }

    /// Returns the end of the item of `kind` at `offset`, or `None` if it
    /// cannot be read.
    fn item_end(&self, kind: ItemType, offset: usize, limits: &Limits) -> Option<usize> {
        let data = self.data.0;
        let off32 = u32::try_from(offset).ok()?;
        let counted = |size: usize| -> Option<usize> {
            let n = bytes_at(data, offset, 4, "count")
                .ok()
                .and_then(|b| u32_at(b, 0))?;
            Some(
                offset
                    .saturating_add(4)
                    .saturating_add(usize::try_from(n).ok()?.saturating_mul(size)),
            )
        };
        match kind {
            ItemType::StringData => {
                let s = DexStr::parse(data, offset).ok()?;
                s.is_terminated().then(|| {
                    s.data_offset()
                        .saturating_add(s.raw().len())
                        .saturating_add(1)
                })
            }
            ItemType::TypeList => counted(2),
            ItemType::AnnotationSetRefList | ItemType::AnnotationSet => counted(4),
            ItemType::ClassData => ClassData::parse(data, offset)
                .ok()?
                .bounded(self.header.field_ids_size(), self.header.method_ids_size())
                .end()
                .ok(),
            ItemType::Code => self.code_at(off32).ok()?.end().ok(),
            ItemType::DebugInfo => DebugInfo::parse(data, offset).ok()?.end().ok(),
            ItemType::Annotation => AnnotationItem::parse(data, offset, limits)
                .ok()?
                .annotation()
                .end()
                .ok(),
            ItemType::EncodedArray => EncodedArray::parse(data, offset, limits).ok()?.end().ok(),
            ItemType::AnnotationsDirectory => {
                Some(AnnotationsDirectory::parse(data, offset).ok()?.end())
            }
            ItemType::HiddenapiClassData => {
                let size = bytes_at(data, offset, 4, "size")
                    .ok()
                    .and_then(|b| u32_at(b, 0))?;
                Some(offset.saturating_add(usize::try_from(size).ok()?))
            }
            ItemType::MapList => counted(12),
            // ART's walk (`CheckIntraSection`) moves past the header by the
            // stored `header_size`: 0x70, or 0x78 for 041.
            ItemType::Header => {
                Some(offset.saturating_add(
                    usize::try_from(self.header.header_size()).unwrap_or(usize::MAX),
                ))
                .filter(|&end| end <= data.len())
            }
            other => other
                .item_size()
                .map(|s| offset.saturating_add(s))
                .filter(|&end| end <= data.len()),
        }
    }

    /// Returns the sections the map list places, in its order, each walked
    /// item by item to where it ends. A type the map names a second time is
    /// walked once (ART refuses such a map, `CheckMap`, and walking each
    /// repeat would multiply the work); an unknown type is not walked. Linear
    /// in the file, as [`Dex::audit`].
    pub fn sections(&self, limits: &Limits) -> Vec<Section> {
        self.walk_sections(limits, |_, _| {})
    }

    /// Walks the map's sections as [`Dex::sections`] does, handing `visit`
    /// each item's type and offset as the walk reaches it.
    fn walk_sections(
        &self,
        limits: &Limits,
        mut visit: impl FnMut(ItemType, usize),
    ) -> Vec<Section> {
        let Some(map) = self.map else {
            return Vec::new();
        };
        let mut sections = Vec::new();
        let mut walked = 0_u32;
        for item in map.items() {
            let kind = item.item_type();
            if let ItemType::Unknown(_) = kind {
                continue;
            }
            if walked & kind.bit_mask() != 0 {
                continue;
            }
            walked |= kind.bit_mask();
            let start = usize::try_from(item.item_offset()).unwrap_or(usize::MAX);
            let align = kind.alignment();
            let count = if kind == ItemType::Header || kind == ItemType::MapList {
                1
            } else {
                item.size()
            };
            let mut end = Some(start);
            for _ in 0..count {
                let Some(at) = end else {
                    break;
                };
                let pos = if kind.item_size().is_some() {
                    at
                } else {
                    align_up(at, align)
                };
                visit(kind, pos);
                end = self.item_end(kind, pos, limits);
            }
            sections.push(Section {
                kind,
                start,
                count: item.size(),
                end,
                entry: self.data_start.saturating_add(item.offset()),
            });
        }
        sections
    }

    /// Returns where consecutive `sections` (as [`Dex::sections`] returns
    /// them) meet out of order: a section starting before the previous one
    /// ends, or past where its alignment puts it. A gap is not one from
    /// version 041 on, where ART does not check what lies between sections
    /// (`CheckPadding`): in a container, other entries' bytes lie there by
    /// design.
    pub fn seams(&self, sections: &[Section]) -> Vec<Seam> {
        let mut seams = Vec::new();
        // Where the previous section ends (its start when the walk could
        // not tell).
        let mut prev_end: Option<usize> = None;
        for section in sections {
            let start = section.start;
            if let Some(from) = prev_end {
                let kind = if start < from {
                    Some(SeamKind::Overlap)
                } else if start > align_up(from, section.kind.alignment())
                    && !self.version().has_container()
                {
                    Some(SeamKind::Gap)
                } else {
                    None
                };
                if let Some(kind) = kind {
                    seams.push(Seam {
                        kind,
                        from,
                        to: start,
                        entry: section.entry,
                    });
                }
            }
            prev_end = Some(section.end.unwrap_or(start));
        }
        seams
    }

    /// Notes map sections that overlap, leave gaps, or are misaligned, from
    /// where the walk finds each one ends; the walk checks the type lists'
    /// indices and the code items as it reaches them. Returns the sections.
    fn audit_sections(&self, limits: &Limits, notes: &mut Notes) -> Vec<Section> {
        let types = self.types().len();
        let sections = self.walk_sections(limits, |kind, pos| {
            let at = u32::try_from(pos).unwrap_or(u32::MAX);
            if kind == ItemType::TypeList
                && let Ok(list) = self.type_list(at)
            {
                // Each list once, as the section holds it.
                for t in list.items() {
                    self.check_index(notes, t.offset(), t.type_idx().get(), types);
                }
            }
            if kind == ItemType::Code
                && let Ok(code) = self.code_at(at)
            {
                // Each code item once, as the section holds it: a file whose
                // methods share one body cannot make the audit quadratic.
                self.audit_code(&code, notes);
            }
        });
        for section in &sections {
            let align = section.kind.alignment();
            let start = section.start;
            if start.checked_rem(align).is_some_and(|r| r != 0) {
                let at = section.entry.saturating_add(8);
                notes.add(NoteKind::SectionMisaligned, at, start as u64, align as u64);
            }
        }
        for seam in self.seams(&sections) {
            let kind = match seam.kind {
                SeamKind::Overlap => NoteKind::SectionOverlap,
                SeamKind::Gap => NoteKind::SectionGap,
            };
            let at = seam.entry.saturating_add(8);
            notes.add(kind, at, seam.from as u64, seam.to as u64);
        }
        sections
    }
}
