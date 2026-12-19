//! Tests of the DEX skeleton against the hello fixture and mutations of it.

use super::map::{Seam, SeamKind};
use super::*;

/// Returns the hello fixture's DEX (dexdump listing beside it).
fn hello() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/samples/hello/classes.dex"
    ))
    .unwrap()
}

/// Sets the little-endian `u32` at `at`.
fn put(d: &mut [u8], at: usize, v: u32) {
    d[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

#[test]
fn hello_skeleton_matches_dexdump() {
    let d = hello();
    let (dex, notes) = Dex::parse_with(&d, &Limits::NONE).unwrap();
    assert!(notes.is_empty(), "{notes:?}");
    let h = dex.header();
    assert_eq!(dex.version(), Version::V035);
    assert_eq!(h.checksum(), 0x6f39_b496);
    assert_eq!(h.file_size(), 1188);
    assert_eq!(h.header_size(), 112);
    assert_eq!((h.string_ids_size(), h.string_ids_off()), (21, 112));
    assert_eq!((h.type_ids_size(), h.type_ids_off()), (6, 196));
    assert_eq!((h.proto_ids_size(), h.proto_ids_off()), (6, 220));
    assert_eq!((h.field_ids_size(), h.field_ids_off()), (1, 292));
    assert_eq!((h.method_ids_size(), h.method_ids_off()), (8, 300));
    assert_eq!((h.class_defs_size(), h.class_defs_off()), (1, 364));
    assert_eq!((h.data_size(), h.data_off()), (792, 396));
    assert_eq!(dex.computed_checksum(), h.checksum());
    assert_eq!(dex.computed_signature(), h.signature());
    assert_eq!(dex.strings().len(), 21);
    assert_eq!(dex.class_defs().len(), 1);
    let cls = dex.class_defs().get(0).unwrap();
    assert_eq!(cls.class_idx(), TypeIdx(4));
    assert_eq!(
        dex.type_descriptor(TypeIdx(4)).unwrap().raw(),
        b"Lorg/dexscope/hello/Main;"
    );
    assert_eq!(
        dex.type_descriptor(TypeIdx(1)).unwrap().raw(),
        b"Ljava/lang/Object;"
    );
    assert!(dex.map().is_some());
    assert!(matches!(
        dex.string(StringIdx(21)),
        Err(Error::BadIndex {
            index: 21,
            count: 21,
            ..
        })
    ));
}

#[test]
fn hard_failures() {
    let d = hello();
    assert!(matches!(
        Dex::parse(&d[..0x6f]),
        Err(Error::Truncated { .. })
    ));
    let mut bad = d.clone();
    bad[1] = b'X';
    assert!(matches!(Dex::parse(&bad), Err(Error::BadMagic { .. })));
    let mut swapped = d.clone();
    put(&mut swapped, 0x28, REVERSE_ENDIAN_CONSTANT);
    assert!(matches!(
        Dex::parse(&swapped),
        Err(Error::Unsupported { .. })
    ));
}

#[test]
fn skeleton_disagreements_are_notes() {
    let mut d = hello();
    put(&mut d, 0x28, 0x1111_1111);
    put(&mut d, 0x24, 0x80);
    put(&mut d, 0x2c, 4);
    put(&mut d, 0x20, 2000);
    d[6] = b'6';
    let (_, notes) = Dex::parse_with(&d, &Limits::NONE).unwrap();
    for kind in [
        NoteKind::EndianTag,
        NoteKind::HeaderSizeUnusual,
        NoteKind::LinkSectionPresent,
        NoteKind::FileSizeDiffers,
        NoteKind::VersionUnknown,
    ] {
        assert!(notes.contains(kind), "{kind:?}: {notes:?}");
    }
    let n = notes
        .iter()
        .find(|n| n.kind == NoteKind::FileSizeDiffers)
        .unwrap();
    assert_eq!((n.offset, n.declared, n.actual), (0x20, 2000, 1188));
}

#[test]
fn clamped_sections_and_map_disagreements() {
    let mut d = hello();
    // string_ids_size far beyond the file.
    put(&mut d, 0x38, 100_000);
    let (dex, notes) = Dex::parse_with(&d, &Limits::NONE).unwrap();
    let n = notes
        .iter()
        .find(|n| n.kind == NoteKind::SectionClamped)
        .unwrap();
    assert_eq!((n.offset, n.declared), (0x38, 100_000));
    assert_eq!(dex.strings().len() as u64, n.actual);
    assert!(notes.contains(NoteKind::MapDisagreesWithHeader));

    let mut d = hello();
    put(&mut d, 0x34, 0);
    let (dex, notes) = Dex::parse_with(&d, &Limits::NONE).unwrap();
    assert!(dex.map().is_none());
    assert!(notes.contains(NoteKind::MapMissing));
}

#[test]
fn map_order_and_unknown_types_are_notes() {
    let d = hello();
    let dex = Dex::parse(&d).unwrap();
    let map = dex.map().unwrap();
    let first = map.items().get(0).unwrap().offset();
    let second = map.items().get(1).unwrap().offset();
    let mut m = d.clone();
    // Second item's type becomes unknown; its offset goes before the first's.
    m[second..second + 2].copy_from_slice(&0x7777_u16.to_le_bytes());
    put(&mut m, second + 8, 0);
    let _ = first;
    let (_, notes) = Dex::parse_with(&m, &Limits::NONE).unwrap();
    assert!(notes.contains(NoteKind::MapUnknownType));
    assert!(notes.contains(NoteKind::MapUnsorted));
}

/// **The sections of a conforming file tile it.** d8 writes the header
/// first and the map list last, each section starting where the one before
/// it ends, rounded up to its own alignment; so the walk's sections start at
/// zero, follow one another in map order with no byte left over, and the
/// last ends at the file's size.
#[test]
fn the_sections_of_a_conforming_file_tile_it() {
    let d = hello();
    let dex = Dex::parse(&d).unwrap();
    let sections = dex.sections(&Limits::NONE);
    let map = dex.map().unwrap();
    assert_eq!(sections.len(), map.items().len());
    assert_eq!(
        sections.first().map(|s| (s.kind, s.start)),
        Some((ItemType::Header, 0))
    );
    assert_eq!(sections.last().map(|s| s.kind), Some(ItemType::MapList));
    assert_eq!(sections.last().and_then(|s| s.end), Some(d.len()));
    for pair in sections.windows(2) {
        let (before, after) = (pair[0], pair[1]);
        let end = before.end.expect("every section of the fixture reads");
        let align = after.kind.alignment();
        assert_eq!(
            after.start,
            end.div_ceil(align) * align,
            "{before:?} then {after:?}"
        );
    }
}

/// **Sections meeting out of order are seams, both ways.** A conforming
/// file has none. With the string ids moved 16 bytes back, into the header,
/// they overlap the header by 16 bytes and leave 16 bytes before the type ids
/// that no section holds; the audit notes each where the map item states the
/// section, and returns the sections it walked.
#[test]
fn sections_meeting_out_of_order_are_seams() {
    let d = hello();
    let dex = Dex::parse(&d).unwrap();
    assert_eq!(dex.seams(&dex.sections(&Limits::NONE)), []);

    let strings = dex.map().unwrap().items().get(1).unwrap();
    assert_eq!(strings.item_type(), ItemType::StringId);
    let (start, count) = (strings.item_offset() as usize, strings.size() as usize);
    let mut m = d.clone();
    put(&mut m, strings.offset() + 8, (start - 16) as u32);
    let (moved, mut notes) = Dex::parse_with(&m, &Limits::NONE).unwrap();
    let sections = moved.audit(&Limits::NONE, &mut notes);
    assert_eq!(
        sections,
        moved.sections(&Limits::NONE),
        "the audit walks the same sections"
    );
    let seams = moved.seams(&sections);
    let entry = strings.offset();
    let next = moved.map().unwrap().items().get(2).unwrap().offset();
    assert_eq!(
        seams,
        [
            Seam {
                kind: SeamKind::Overlap,
                from: start,
                to: start - 16,
                entry
            },
            Seam {
                kind: SeamKind::Gap,
                from: start - 16 + 4 * count,
                to: start + 4 * count,
                entry: next
            },
        ]
    );
    assert_eq!(seams.iter().map(Seam::len).collect::<Vec<_>>(), [16, 16]);
    for (kind, seam) in [
        (NoteKind::SectionOverlap, &seams[0]),
        (NoteKind::SectionGap, &seams[1]),
    ] {
        assert!(
            notes
                .iter()
                .any(|n| n.kind == kind && n.offset == seam.entry + 8),
            "{kind:?} noted at its map item"
        );
    }
}

#[test]
fn a_repeated_map_type_is_noted_and_walked_once() {
    let d = hello();
    let dex = Dex::parse(&d).unwrap();
    let map = dex.map().unwrap();
    let items = map.items();
    // The last item (the map list itself) repeats the type of the one
    // before it, at that one's offset: a second walk of the same section.
    let n = items.len();
    let before = items.get(n - 2).unwrap();
    let last = items.get(n - 1).unwrap().offset();
    let mut m = d.clone();
    m[last..last + 2].copy_from_slice(&before.item_type().code().to_le_bytes());
    put(&mut m, last + 4, before.size());
    put(&mut m, last + 8, before.item_offset());
    let (_, notes) = Dex::parse_with(&m, &Limits::NONE).unwrap();
    let dup = notes
        .iter()
        .find(|n| n.kind == NoteKind::MapDuplicateType)
        .unwrap();
    assert_eq!(dup.declared, u64::from(before.item_type().code()));
    // Walked once: the repeat adds no section note of its own.
    let walk = |data: &[u8]| {
        let n = audit(data);
        n.count(NoteKind::SectionOverlap) + n.count(NoteKind::SectionGap)
    };
    assert_eq!(walk(&m), walk(&d));
    assert!(!audit(&d).contains(NoteKind::MapDuplicateType));
}

#[test]
fn per_reference_checks_stop_at_the_step_limit() {
    let d = corpus("d8-api21.dex");
    let dex = Dex::parse(&d).unwrap();
    let run = |limits: &Limits| {
        let mut notes = Notes::new(&Limits::NONE);
        dex.audit(limits, &mut notes);
        notes
            .iter()
            .map(|n| (n.kind, n.declared, n.actual))
            .collect::<Vec<_>>()
    };
    let full = run(&Limits::NONE);
    assert!(full.iter().all(|n| n.0 != NoteKind::AuditIncomplete));
    // Two steps: the string order check stops first, once.
    let cut = run(&Limits::NONE.with_audit_steps(2));
    let stops: Vec<_> = cut
        .iter()
        .filter(|n| n.0 == NoteKind::AuditIncomplete)
        .collect();
    assert_eq!(stops, [&(NoteKind::AuditIncomplete, 2, 1)]);
    // Enough steps for every check: the same notes as unbounded.
    assert_eq!(run(&Limits::NONE.with_audit_steps(1 << 30)), full);
}

/// Returns the notes `audit` pushes for `data`.
fn audit(data: &[u8]) -> Notes {
    let dex = Dex::parse(data).unwrap();
    let mut notes = Notes::new(&Limits::NONE);
    dex.audit(&Limits::NONE, &mut notes);
    notes
}

/// Returns a corpus fixture.
fn corpus(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/samples/dex/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

#[test]
fn clean_files_audit_clean() {
    for name in [
        "d8-debug-api21.dex",
        "d8-api21.dex",
        "d8-api24.dex",
        "d8-api26.dex",
        "d8-api28.dex",
        "d8-api30.dex",
        "d8-api35.dex",
        "r8-api21.dex",
        "r8-api28.dex",
        "d8-nodesugar-api26.dex",
        "v040.dex",
        "hiddenapi.dex",
    ] {
        let notes = audit(&corpus(name));
        assert!(notes.is_empty(), "{name}: {notes:?}");
    }
    assert!(audit(&hello()).is_empty());
}

#[test]
fn digests_are_checked() {
    let mut d = hello();
    d[8] ^= 1;
    let notes = audit(&d);
    assert!(notes.contains(NoteKind::ChecksumMismatch));
    assert!(!notes.contains(NoteKind::SignatureMismatch));
    let mut d = hello();
    let last = d.len() - 1;
    d[last] ^= 0x40;
    let notes = audit(&d);
    assert!(notes.contains(NoteKind::ChecksumMismatch));
    assert!(notes.contains(NoteKind::SignatureMismatch));
}

#[test]
fn ids_out_of_order_and_out_of_range() {
    let d = hello();
    let dex = Dex::parse(&d).unwrap();
    // Swap the first two type ids: type ids out of order.
    let t = dex.types().offset();
    let mut m = d.clone();
    let (a, b) = (m[t..t + 4].to_vec(), m[t + 4..t + 8].to_vec());
    m[t..t + 4].copy_from_slice(&b);
    m[t + 4..t + 8].copy_from_slice(&a);
    assert!(audit(&m).contains(NoteKind::IdsUnsorted));
    // The first method id names a string past the table and a class after
    // the second method's: out of range and out of order.
    let mid = dex.methods().offset();
    let mut m = d.clone();
    put(&mut m, mid + 4, 9999);
    m[mid..mid + 2].copy_from_slice(&0xfffe_u16.to_le_bytes());
    let notes = audit(&m);
    assert!(notes.contains(NoteKind::IndexOutOfRange));
    assert!(notes.contains(NoteKind::IdsUnsorted));
}

#[test]
fn class_defs_repeated_and_out_of_order() {
    let d = corpus("d8-api21.dex");
    let dex = Dex::parse(&d).unwrap();
    let defs = dex.class_defs();
    // Find a class whose superclass is defined later or earlier in the file.
    let first = defs.get(0).unwrap();
    let mut m = d.clone();
    // The second definition claims the first's type: a duplicate.
    let second = defs.get(1).unwrap().offset();
    m[second..second + 2].copy_from_slice(&first.class_idx().get().to_le_bytes()[..2]);
    assert!(audit(&m).contains(NoteKind::DuplicateClassDef));
    // The first definition's superclass becomes the last class's type:
    // ART checks the order from version 037 only, so a 035 file has no
    // note and a 037 file has one.
    let superclass_later = |d: &[u8]| {
        let dex = Dex::parse(d).unwrap();
        let defs = dex.class_defs();
        let first = defs.get(0).unwrap();
        let last = defs.get(defs.len() - 1).unwrap();
        let mut m = d.to_vec();
        let at = first.offset() + 8;
        m[at..at + 2].copy_from_slice(&last.class_idx().get().to_le_bytes()[..2]);
        m
    };
    assert_eq!(dex.version(), Version::V035);
    assert!(!audit(&superclass_later(&d)).contains(NoteKind::ClassDefOrder));
    let d37 = corpus("d8-api24.dex");
    assert_eq!(Dex::parse(&d37).unwrap().version(), Version::V037);
    assert!(!audit(&d37).contains(NoteKind::ClassDefOrder));
    assert!(audit(&superclass_later(&d37)).contains(NoteKind::ClassDefOrder));
    // A class its own superclass: noted from 037 only, as ART checks it.
    let own = |d: &[u8]| {
        let dex = Dex::parse(d).unwrap();
        let first = dex.class_defs().get(0).unwrap();
        let mut m = d.to_vec();
        let at = first.offset() + 8;
        m[at..at + 4].copy_from_slice(&first.class_idx().get().to_le_bytes());
        m
    };
    assert!(!audit(&own(&d)).contains(NoteKind::ClassDefOrder));
    assert!(audit(&own(&d37)).contains(NoteKind::ClassDefOrder));
    // An interface defined after the class implementing it: the first
    // class with interfaces gets the last class's type as its first one.
    let interface_later = |d: &[u8]| {
        let dex = Dex::parse(d).unwrap();
        let defs = dex.class_defs();
        let last = defs.get(defs.len() - 1).unwrap();
        let with = (0..defs.len() - 1)
            .map(|i| defs.get(i).unwrap())
            .find(|c| c.interfaces_off() != 0)
            .unwrap();
        let mut m = d.to_vec();
        // A type list: its u32 size, then u16 type indices.
        let at = with.interfaces_off() as usize + 4;
        m[at..at + 2].copy_from_slice(&last.class_idx().get().to_le_bytes()[..2]);
        m
    };
    assert!(!audit(&interface_later(&d)).contains(NoteKind::ClassDefOrder));
    assert!(audit(&interface_later(&d37)).contains(NoteKind::ClassDefOrder));
}

#[test]
fn strings_breaking_the_verifier_rules() {
    let d = hello();
    let dex = Dex::parse(&d).unwrap();
    let s = dex.string(StringIdx(5)).unwrap();
    let mut m = d.clone();
    // Declare one code unit more than the string has.
    m[s.offset()] += 1;
    let notes = audit(&m);
    let n = notes
        .iter()
        .find(|n| n.kind == NoteKind::StringDataInvalid)
        .unwrap();
    assert_eq!(n.offset, s.offset());
    assert_eq!(n.declared, n.actual + 1);
}

#[test]
fn code_clamped_and_tries_outside() {
    let d = corpus("d8-debug-api21.dex");
    let dex = Dex::parse(&d).unwrap();
    // A code item with tries.
    let code = dex
        .classes()
        .filter_map(|c| c.data().ok().flatten())
        .flat_map(|data| data.methods().flatten().collect::<Vec<_>>())
        .filter(|m| m.code_off != 0)
        .map(|m| dex.code_at(m.code_off).unwrap())
        .find(|c| c.tries_size() > 0)
        .unwrap();
    let t = code.tries().get(0).unwrap().offset();
    let mut m = d.clone();
    m[t + 4..t + 6].copy_from_slice(&0xfff0_u16.to_le_bytes());
    assert!(audit(&m).contains(NoteKind::TryOutsideCode));
    let mut m = d.clone();
    m[t + 6..t + 8].copy_from_slice(&0xfff0_u16.to_le_bytes());
    assert!(audit(&m).contains(NoteKind::HandlerOutsideCode));
    // The last code item's instruction count runs off the file.
    let mut m = d.clone();
    put(&mut m, code.offset() + 12, 0x0100_0000);
    let notes = audit(&m);
    assert!(notes.contains(NoteKind::InsnsSizeClamped));
}

#[test]
fn sections_overlapping_gapped_and_misaligned() {
    let d = hello();
    let dex = Dex::parse(&d).unwrap();
    let map = dex.map().unwrap();
    let items: Vec<_> = map.items().iter().collect();
    // Move the type_list section (4-aligned) by two bytes: misaligned, and it
    // now overlaps or leaves a gap with its neighbours.
    let tl = items
        .iter()
        .find(|i| i.item_type() == ItemType::TypeList)
        .unwrap();
    let mut m = d.clone();
    put(&mut m, tl.offset() + 8, tl.item_offset() + 2);
    let notes = audit(&m);
    assert!(notes.contains(NoteKind::SectionMisaligned), "{notes:?}");
    assert!(notes.contains(NoteKind::SectionGap) || notes.contains(NoteKind::SectionOverlap));
    // Pull the code section back by four bytes: it overlaps what precedes it.
    let code = items
        .iter()
        .find(|i| i.item_type() == ItemType::Code)
        .unwrap();
    let mut m = d.clone();
    put(&mut m, code.offset() + 8, code.item_offset() - 4);
    assert!(audit(&m).contains(NoteKind::SectionOverlap));
    // Push it forward by four: a gap.
    let mut m = d.clone();
    put(&mut m, code.offset() + 8, code.item_offset() + 4);
    assert!(audit(&m).contains(NoteKind::SectionGap));
}

#[test]
fn roles_and_imports() {
    let d = hello();
    let dex = Dex::parse(&d).unwrap();
    let mut roles = vec![roles::StringRole::default(); dex.strings().len()];
    dex.string_roles(&mut roles);
    let text: Vec<_> = (0..roles.len())
        .filter(|&i| roles[i].is_text())
        .map(|i| {
            dex.string(StringIdx(i as u32))
                .unwrap()
                .to_str_lossy()
                .into_owned()
        })
        .collect();
    assert!(text.contains(&"hello, ".to_string()), "{text:?}");
    let main = dex.find_type(b"Lorg/dexscope/hello/Main;").unwrap();
    let desc = dex.types().get(main.as_usize()).unwrap().descriptor_idx();
    assert!(roles[desc.as_usize()].has(roles::StringRole::TYPE_DESCRIPTOR));
    let mut bits = Vec::new();
    dex.defined(&mut bits);
    let external: Vec<_> = dex.external_types(&bits).collect();
    assert!(!external.contains(&main));
    assert_eq!(external.len(), dex.types().len() - 1);
    assert!(dex.external_methods(&bits).count() > 0);
    assert_eq!(dex.external_fields(&bits).count(), 0);
    assert!(
        dex.class_by_descriptor(b"Lorg/dexscope/hello/Main;")
            .is_some()
    );
    assert!(dex.class_by_descriptor(b"Ljava/lang/Object;").is_none());
}

#[test]
fn a_huge_section_count_ends_with_the_data() {
    // The map's string_id entry declares four billion items: the section
    // walk stops where the data does instead of counting them all.
    let d = hello();
    let dex = Dex::parse(&d).unwrap();
    let item = dex
        .map()
        .unwrap()
        .items()
        .iter()
        .find(|i| i.item_type() == ItemType::StringId)
        .unwrap();
    let mut m = d.clone();
    put(&mut m, item.offset() + 4, u32::MAX);
    let start = std::time::Instant::now();
    let _ = audit(&m);
    assert!(start.elapsed() < std::time::Duration::from_secs(1));
    let (_, skeleton) = Dex::parse_with(&m, &Limits::NONE).unwrap();
    assert!(skeleton.contains(NoteKind::MapDisagreesWithHeader));
}

/// Returns the code item of the first method named `name` in a corpus file.
fn code_of<'a>(dex: &Dex<'a>, name: &[u8]) -> code::CodeItem<'a> {
    for class in dex.classes() {
        let Ok(Some(data)) = class.data() else {
            continue;
        };
        for m in data.methods().flatten() {
            let r = dex.method(m.index).unwrap();
            if dex.string(r.id().name_idx()).unwrap().raw() == name && m.code_off != 0 {
                return dex.code_at(m.code_off).unwrap();
            }
        }
    }
    panic!("no method {name:?}");
}

/// Writes code unit `pc` of `code` in the file bytes.
fn put_unit(d: &mut [u8], code: &code::CodeItem<'_>, pc: usize, v: u16) {
    let at = code.insns_offset() + pc * 2;
    d[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

#[test]
fn dalvik_notes_unused_truncated_and_targets() {
    let d = corpus("d8-api21.dex");
    let dex = Dex::parse(&d).unwrap();
    let code = code_of(&dex, b"sum");
    // An unused opcode at the entry.
    let mut m = d.clone();
    put_unit(&mut m, &code, 0, 0x003e);
    assert!(audit(&m).contains(NoteKind::UnusedOpcode));
    // A goto far past the end.
    let mut m = d.clone();
    put_unit(&mut m, &code, 0, 0x7f28);
    assert!(audit(&m).contains(NoteKind::TargetOutsideCode));
    // const-wide (five units) as the last unit: truncated.
    let last = code.insns().len() - 1;
    let mut m = d.clone();
    put_unit(&mut m, &code, last, 0x0018);
    let notes = audit(&m);
    let n = notes
        .iter()
        .find(|n| n.kind == NoteKind::TruncatedInstruction)
        .unwrap();
    assert_eq!(n.offset, code.insns_offset() + last * 2);
    assert_eq!(n.declared, last as u64);
}

#[test]
fn dalvik_notes_payloads() {
    let d = corpus("d8-api21.dex");
    let dex = Dex::parse(&d).unwrap();
    let code = code_of(&dex, b"strings");
    let (pc, insn) = code
        .instructions()
        .map(|i| i.unwrap())
        .find(|i| i.opcode == crate::dalvik::Opcode::PackedSwitch)
        .map(|i| (i.offset as usize, i))
        .unwrap();
    let target = insn.payload_offset().unwrap() as usize;
    // Payload offset past the code.
    let mut m = d.clone();
    put_unit(&mut m, &code, pc + 1, 0x7fff);
    assert!(audit(&m).contains(NoteKind::PayloadOutsideCode));
    // Payload offset one unit early: misaligned, and the unit there is not the ident.
    let mut m = d.clone();
    put_unit(&mut m, &code, pc + 1, (target - pc - 1) as u16);
    let notes = audit(&m);
    assert!(notes.contains(NoteKind::PayloadMisaligned), "{notes:?}");
    assert!(notes.contains(NoteKind::PayloadIdentDiffers), "{notes:?}");
    // The instruction becomes a sparse-switch naming the packed payload.
    let unit0 = code.insns().get(pc).unwrap();
    let mut m = d.clone();
    put_unit(&mut m, &code, pc, (unit0 & 0xff00) | 0x002c);
    assert!(audit(&m).contains(NoteKind::PayloadIdentDiffers));
    // The return before the spacer and the first payload becomes a const/4:
    // control falls through the spacer into the payload.
    let first = code
        .instructions()
        .map(|i| i.unwrap())
        .find(|i| i.is_payload())
        .unwrap();
    let mut m = d.clone();
    put_unit(&mut m, &code, first.offset as usize - 2, 0x0012);
    assert!(audit(&m).contains(NoteKind::PayloadReachedAsCode));
}
