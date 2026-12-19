//! DEX files, versions 035 to 041.
//!
//! [`Dex::parse`] reads the skeleton of a DEX file (header, map list, the
//! place of every id section) in time proportional to the map, and every
//! accessor reads on demand from the borrowed bytes. [`Dex::parse_with`] also
//! returns the [notes](crate::note) of the skeleton; [`Dex::audit`] walks
//! everything once for the rest.
//!
//! # Where offsets point
//!
//! Every offset stored in a DEX file is relative to a base that ART calls the
//! data range (`art/libdexfile/dex/dex_file.cc`, `GetDataRange` and
//! `GetSection`): the header of a file of versions 035 to 040, and the start
//! of the container for 041, whose headers sit at `header_offset` within it.
//! [`Dex::data`] is that range and every view reads from it, so a view's
//! `offset()` is relative to [`Dex::data_start`]: the file offset whenever the
//! input is a plain DEX file or a whole container.
//!
//! # Tolerance
//!
//! The reader accepts every file ART accepts and more: a stored checksum,
//! signature, file size, header size, endian tag, or map that disagrees with
//! the bytes is a note, not an error, and the bytes are read as they are.
//! Only a header that cannot be read (too short, wrong magic, a version above
//! 041, a byte-swapped file) is an error. A section whose stored count runs
//! past the data is clamped to the items that fit, with a note.
//!
//! # Shared items
//!
//! Items are addressed by offset, and a file may point many references at one
//! item (two methods sharing a body, every member sharing an annotation set).
//! The views are lazy and keep no cache, so a walk that follows every
//! reference reads a shared item once per reference. [`Dex::audit`] walks
//! each section's items once instead. A caller that must bound its work on
//! hostile input dedupes by offset, as an analysis that processes each
//! distinct item once does anyway.

pub mod annotation;
pub mod audit;
pub mod class;
pub mod code;
pub mod container;
pub mod debug;
pub mod flags;
pub mod handle;
pub mod header;
pub mod hidden;
pub mod ids;
pub mod java;
pub mod map;
pub mod mutf8;
pub mod refs;
pub mod roles;
pub mod tries;
pub mod value;

use core::cmp::Ordering;

use sha1::{Digest, Sha1};

use crate::{
    blob::Blob,
    error::{Error, Result},
    hash,
    limits::Limits,
    note::{NoteKind, Notes},
    table::{FixedView, Table},
};

use self::{
    annotation::AnnotationsDirectory,
    class::Class,
    code::CodeItem,
    debug::DebugInfo,
    handle::{CallSiteId, MethodHandleItem},
    header::{ENDIAN_CONSTANT, HeaderItem, REVERSE_ENDIAN_CONSTANT, Version},
    hidden::HiddenApi,
    ids::{ClassDef, FieldId, MethodId, ProtoId, StringId, StringIdx, TypeId, TypeIdx, TypeList},
    map::{ItemType, MapList},
    mutf8::DexStr,
    value::EncodedArray,
};

/// Offsets of the header fields the skeleton notes name.
mod field {
    /// `file_size`.
    pub const FILE_SIZE: usize = 0x20;
    /// `header_size`.
    pub const HEADER_SIZE: usize = 0x24;
    /// `endian_tag`.
    pub const ENDIAN_TAG: usize = 0x28;
    /// `link_size`.
    pub const LINK_SIZE: usize = 0x2c;
    /// `map_off`.
    pub const MAP_OFF: usize = 0x34;
    /// `container_size` (041).
    pub const CONTAINER_SIZE: usize = 0x70;
    /// `header_offset` (041).
    pub const HEADER_OFFSET: usize = 0x74;
}

/// A DEX file: its header, its map, and views of everything in it.
///
/// `Copy`: a `Dex` is a handful of borrowed slices and offsets.
#[derive(Debug, Clone, Copy)]
pub struct Dex<'a> {
    /// The input the file was read from.
    input: Blob<&'a [u8]>,
    /// The data range every stored offset is relative to.
    data: Blob<&'a [u8]>,
    /// Offset of `data` in the input.
    data_start: usize,
    /// The header.
    header: HeaderItem<'a>,
    /// The map list, when it could be read.
    map: Option<MapList<'a>>,
    /// The caller's bound on the bytes searched for one string's end.
    string_bytes: usize,
    /// Which entry of its container the file is, counted from 0.
    entry: usize,
}

/// One id section as the header places it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdSection {
    /// The section's type.
    pub kind: ItemType,
    /// The stored count.
    pub size: u32,
    /// The stored offset.
    pub offset: u32,
    /// The offset of the header's count field (the offset field follows it).
    pub field_offset: usize,
}

impl<'a> Dex<'a> {
    /// Reads the skeleton of the DEX file in `data`.
    ///
    /// For a 041 container this is its first file, and [`Dex::parse_with`]
    /// notes `MoreContainerEntries` when others follow; use
    /// [`DexContainer`](container::DexContainer) to read all of them.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if the header does not fit; [`Error::BadMagic`] if
    /// the magic is not `dex\n` and three digits; [`Error::Unsupported`] for a
    /// version above 041 or a byte-swapped file.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        Self::parse_at(data, 0, 0, None, &Limits::NONE, true)
    }

    /// Reads the skeleton as [`Dex::parse`] does and returns its notes.
    ///
    /// # Errors
    ///
    /// The errors of [`Dex::parse`].
    pub fn parse_with(data: &'a [u8], limits: &Limits) -> Result<(Self, Notes)> {
        let mut notes = Notes::new(limits);
        let dex = Self::parse_at(data, 0, 0, Some(&mut notes), limits, true)?;
        Ok((dex, notes))
    }

    /// Reads the skeleton of the file whose header is at `header_off` of
    /// `input`, its container's `entry`th, pushing the skeleton's notes into
    /// `notes` when given; the string bound of `limits` applies to every
    /// later string read. A
    /// `standalone` read of a container's first entry notes that more follow;
    /// [`DexContainer`](container::DexContainer) reads every entry itself.
    ///
    /// # Errors
    ///
    /// The errors of [`Dex::parse`].
    fn parse_at(
        input: &'a [u8],
        header_off: usize,
        entry: usize,
        mut notes: Option<&mut Notes>,
        limits: &Limits,
        standalone: bool,
    ) -> Result<Self> {
        let header = HeaderItem::parse(input, header_off)?;
        let at = |field: usize| header_off.saturating_add(field);
        let mut note = |kind: NoteKind, offset: usize, declared: u64, actual: u64| {
            if let Some(n) = notes.as_deref_mut() {
                n.add(kind, offset, declared, actual);
            }
        };

        let endian = header.endian_tag();
        if endian == REVERSE_ENDIAN_CONSTANT {
            return Err(Error::Unsupported {
                what: "dex endian_tag (byte-swapped file)",
                value: u64::from(endian),
            });
        }
        if endian != ENDIAN_CONSTANT {
            note(
                NoteKind::EndianTag,
                at(field::ENDIAN_TAG),
                u64::from(endian),
                u64::from(ENDIAN_CONSTANT),
            );
        }
        let version = header.version();
        if !version.is_known() {
            note(
                NoteKind::VersionUnknown,
                header_off.saturating_add(4),
                u64::from(version.number()),
                0,
            );
        }
        let expected = version.expected_header_size();
        if usize::try_from(header.header_size()).ok() != Some(expected) {
            note(
                NoteKind::HeaderSizeUnusual,
                at(field::HEADER_SIZE),
                u64::from(header.header_size()),
                expected as u64,
            );
        }

        // The data range (GetDataRange): from the container start for 041,
        // which lies header_offset bytes before the header; else the file.
        // Trailing bytes stay readable; ART would stop at file_size.
        let file_available = input.len().saturating_sub(header_off);
        let file_size = u64::from(header.file_size());
        let data_start = match header.header_offset() {
            Some(stored) => {
                let stored = usize::try_from(stored).unwrap_or(usize::MAX);
                if stored != header_off {
                    note(
                        NoteKind::HeaderOffsetDiffers,
                        at(field::HEADER_OFFSET),
                        stored as u64,
                        header_off as u64,
                    );
                }
                let start = header_off.saturating_sub(stored);
                if let Some(container) = header.container_size() {
                    let available = input.len().saturating_sub(start) as u64;
                    if u64::from(container) != available {
                        note(
                            NoteKind::FileSizeDiffers,
                            at(field::CONTAINER_SIZE),
                            u64::from(container),
                            available,
                        );
                    }
                }
                // In a container, the files after this one follow it.
                if file_size > file_available as u64 {
                    note(
                        NoteKind::FileSizeDiffers,
                        at(field::FILE_SIZE),
                        file_size,
                        file_available as u64,
                    );
                }
                start
            }
            None => {
                if file_size != file_available as u64 {
                    note(
                        NoteKind::FileSizeDiffers,
                        at(field::FILE_SIZE),
                        file_size,
                        file_available as u64,
                    );
                }
                header_off
            }
        };
        let data_len = input.len().saturating_sub(data_start);
        let data = input
            .get(data_start..data_start.saturating_add(data_len))
            .unwrap_or(&[]);

        let mut dex = Dex {
            input: Blob(input),
            data: Blob(data),
            data_start,
            header,
            map: None,
            string_bytes: usize::try_from(limits.string_bytes).unwrap_or(usize::MAX),
            entry,
        };

        // A container read through `Dex::parse` holds more files than this one.
        if let Some(container) = header.container_size() {
            let next = header_off.saturating_add(usize::try_from(file_size).unwrap_or(usize::MAX));
            if standalone && u64::try_from(next).is_ok_and(|n| n < u64::from(container)) {
                note(
                    NoteKind::MoreContainerEntries,
                    at(field::FILE_SIZE),
                    next as u64,
                    u64::from(container),
                );
            }
        }
        if header.link_size() != 0 {
            note(
                NoteKind::LinkSectionPresent,
                at(field::LINK_SIZE),
                u64::from(header.link_size()),
                0,
            );
        }
        for section in dex.id_sections() {
            let item = section.kind.item_size().unwrap_or(1);
            let fits = dex.fitting(section.offset, section.size, item);
            if u64::from(section.size) != fits {
                note(
                    NoteKind::SectionClamped,
                    at(section.field_offset),
                    u64::from(section.size),
                    fits,
                );
            }
        }

        let map_off = header.map_off();
        let map = if map_off == 0 {
            None
        } else {
            MapList::parse(data, usize::try_from(map_off).unwrap_or(usize::MAX)).ok()
        };
        match map {
            None => note(
                NoteKind::MapMissing,
                at(field::MAP_OFF),
                u64::from(map_off),
                0,
            ),
            Some(map) => {
                dex.map = Some(map);
                let items = map.items();
                if items.is_clamped() {
                    note(
                        NoteKind::SectionClamped,
                        data_start.saturating_add(map.offset()),
                        u64::from(items.declared_len()),
                        items.len() as u64,
                    );
                }
                let mut last: Option<u32> = None;
                let mut used = 0_u32;
                for item in items {
                    let off = data_start.saturating_add(item.offset());
                    if let ItemType::Unknown(code) = item.item_type() {
                        note(NoteKind::MapUnknownType, off, u64::from(code), 0);
                    }
                    let bit = item.item_type().bit_mask();
                    if used & bit != 0 {
                        note(
                            NoteKind::MapDuplicateType,
                            off,
                            u64::from(item.item_type().code()),
                            u64::from(item.item_offset()),
                        );
                    }
                    used |= bit;
                    if let Some(prev) = last
                        && item.item_offset() <= prev
                    {
                        note(
                            NoteKind::MapUnsorted,
                            off,
                            u64::from(item.item_offset()),
                            u64::from(prev),
                        );
                    }
                    last = Some(item.item_offset());
                }
                for section in dex.id_sections() {
                    match map.find(section.kind) {
                        Some(item) => {
                            if item.size() != section.size {
                                note(
                                    NoteKind::MapDisagreesWithHeader,
                                    data_start.saturating_add(item.offset()).saturating_add(4),
                                    u64::from(section.size),
                                    u64::from(item.size()),
                                );
                            }
                            if item.item_offset() != section.offset {
                                note(
                                    NoteKind::MapDisagreesWithHeader,
                                    data_start.saturating_add(item.offset()).saturating_add(8),
                                    u64::from(section.offset),
                                    u64::from(item.item_offset()),
                                );
                            }
                        }
                        None if section.size != 0 => note(
                            NoteKind::MapDisagreesWithHeader,
                            at(section.field_offset),
                            u64::from(section.size),
                            0,
                        ),
                        None => {}
                    }
                }
                for kind in [ItemType::CallSiteId, ItemType::MethodHandle] {
                    if let Some(item) = map.find(kind) {
                        let size = kind.item_size().unwrap_or(1);
                        let fits = dex.fitting(item.item_offset(), item.size(), size);
                        if u64::from(item.size()) != fits {
                            note(
                                NoteKind::SectionClamped,
                                data_start.saturating_add(item.offset()).saturating_add(4),
                                u64::from(item.size()),
                                fits,
                            );
                        }
                    }
                }
            }
        }
        Ok(dex)
    }

    /// Returns how many items of `size` bytes, of `count` declared, fit at `offset`.
    fn fitting(&self, offset: u32, count: u32, size: usize) -> u64 {
        let room = self
            .data
            .0
            .len()
            .saturating_sub(usize::try_from(offset).unwrap_or(usize::MAX));
        let fits = room.checked_div(size).unwrap_or(0) as u64;
        fits.min(u64::from(count))
    }

    /// Returns the header.
    pub fn header(&self) -> HeaderItem<'a> {
        self.header
    }

    /// Returns the version from the magic.
    pub fn version(&self) -> Version {
        self.header.version()
    }

    /// Returns the map list, when it could be read.
    pub fn map(&self) -> Option<MapList<'a>> {
        self.map
    }

    /// Returns the input the file was read from.
    pub fn input(&self) -> &'a [u8] {
        self.input.0
    }

    /// Returns the data range every stored offset is relative to.
    pub fn data(&self) -> &'a [u8] {
        self.data.0
    }

    /// Returns which entry of its container the file is, counted from 0: 0
    /// for a file read on its own ([`Dex::parse`]) and for a container's
    /// first, `n` for the entry [`DexContainer::get`](container::DexContainer::get)
    /// returns for `n`. Each entry has id sections of its own, so an id names
    /// an item only together with the entry it was read in.
    pub fn entry(&self) -> usize {
        self.entry
    }

    /// Returns the offset of [`Dex::data`] in the input.
    pub fn data_start(&self) -> usize {
        self.data_start
    }

    /// Returns the bytes of this logical file: from its header for
    /// `file_size` bytes, clamped to the input.
    pub fn file_bytes(&self) -> &'a [u8] {
        let start = self.header.offset();
        let size = usize::try_from(self.header.file_size()).unwrap_or(usize::MAX);
        let rest = self.input.0.get(start..).unwrap_or(&[]);
        rest.get(..size).unwrap_or(rest)
    }

    /// Returns the Adler-32 checksum computed as ART computes it: over the
    /// file from the end of the `checksum` field to `file_size` (clamped to
    /// the input).
    pub fn computed_checksum(&self) -> u32 {
        hash::adler32(self.file_bytes().get(12..).unwrap_or(&[]))
    }

    /// Returns the SHA-1 signature computed over the file from the end of the
    /// `signature` field to `file_size` (clamped to the input).
    pub fn computed_signature(&self) -> [u8; 20] {
        let digest = Sha1::digest(self.file_bytes().get(32..).unwrap_or(&[]));
        digest.into()
    }

    /// Returns the six id sections as the header places them.
    pub fn id_sections(&self) -> [IdSection; 6] {
        let h = self.header;
        let s = |kind, size, offset, field_offset| IdSection {
            kind,
            size,
            offset,
            field_offset,
        };
        [
            s(
                ItemType::StringId,
                h.string_ids_size(),
                h.string_ids_off(),
                0x38,
            ),
            s(ItemType::TypeId, h.type_ids_size(), h.type_ids_off(), 0x40),
            s(
                ItemType::ProtoId,
                h.proto_ids_size(),
                h.proto_ids_off(),
                0x48,
            ),
            s(
                ItemType::FieldId,
                h.field_ids_size(),
                h.field_ids_off(),
                0x50,
            ),
            s(
                ItemType::MethodId,
                h.method_ids_size(),
                h.method_ids_off(),
                0x58,
            ),
            s(
                ItemType::ClassDef,
                h.class_defs_size(),
                h.class_defs_off(),
                0x60,
            ),
        ]
    }

    /// Returns the table of `count` items of `T` at `offset` of the data.
    fn table<T: FixedView<'a>>(&self, offset: u32, count: u32) -> Table<'a, T> {
        Table::new(
            self.data.0,
            usize::try_from(offset).unwrap_or(usize::MAX),
            count,
        )
    }

    /// Returns the string ids.
    pub fn strings(&self) -> Table<'a, StringId<'a>> {
        self.table(self.header.string_ids_off(), self.header.string_ids_size())
    }

    /// Returns the type ids.
    pub fn types(&self) -> Table<'a, TypeId<'a>> {
        self.table(self.header.type_ids_off(), self.header.type_ids_size())
    }

    /// Returns the proto ids.
    pub fn protos(&self) -> Table<'a, ProtoId<'a>> {
        self.table(self.header.proto_ids_off(), self.header.proto_ids_size())
    }

    /// Returns the field ids.
    pub fn fields(&self) -> Table<'a, FieldId<'a>> {
        self.table(self.header.field_ids_off(), self.header.field_ids_size())
    }

    /// Returns the method ids.
    pub fn methods(&self) -> Table<'a, MethodId<'a>> {
        self.table(self.header.method_ids_off(), self.header.method_ids_size())
    }

    /// Returns the class definitions.
    pub fn class_defs(&self) -> Table<'a, ClassDef<'a>> {
        self.table(self.header.class_defs_off(), self.header.class_defs_size())
    }

    /// Returns the map item of `kind` as an offset and a count, if the map has one.
    fn map_section(&self, kind: ItemType) -> Option<(u32, u32)> {
        self.map
            .and_then(|m| m.find(kind))
            .map(|i| (i.item_offset(), i.size()))
    }

    /// Returns the item of table `table` at `index`, or [`Error::BadIndex`].
    fn item<T: FixedView<'a>>(table: Table<'a, T>, index: u32, what: &'static str) -> Result<T> {
        usize::try_from(index)
            .ok()
            .and_then(|i| table.get(i))
            .ok_or(Error::BadIndex {
                what,
                index,
                count: u32::try_from(table.len()).unwrap_or(u32::MAX),
            })
    }

    /// Returns the string at `idx`.
    ///
    /// # Errors
    ///
    /// [`Error::BadIndex`] if `idx` is not below the string count; the errors
    /// of [`DexStr::parse`] for its data.
    pub fn string(&self, idx: StringIdx) -> Result<DexStr<'a>> {
        let id = Self::item(self.strings(), idx.get(), "dex string_idx")?;
        DexStr::parse_bounded(
            self.data.0,
            usize::try_from(id.string_data_off()).unwrap_or(usize::MAX),
            self.string_bytes,
        )
    }

    /// Returns the descriptor of the type at `idx`.
    ///
    /// # Errors
    ///
    /// [`Error::BadIndex`] if `idx` or its descriptor index is out of range;
    /// the errors of [`Dex::string`].
    pub fn type_descriptor(&self, idx: TypeIdx) -> Result<DexStr<'a>> {
        let id = Self::item(self.types(), idx.get(), "dex type_idx")?;
        self.string(id.descriptor_idx())
    }

    /// Returns the type list at `offset` of the data (zero: the empty list).
    ///
    /// # Errors
    ///
    /// The errors of [`TypeList::parse`].
    pub fn type_list(&self, offset: u32) -> Result<TypeList<'a>> {
        TypeList::parse(self.data.0, offset)
    }
}

impl<'a> Dex<'a> {
    /// Returns the call site ids (from the map; empty without one).
    pub fn call_sites(&self) -> Table<'a, CallSiteId<'a>> {
        match self.map_section(ItemType::CallSiteId) {
            Some((off, n)) => self.table(off, n),
            None => Table::empty(),
        }
    }

    /// Returns the method handles (from the map; empty without one).
    pub fn method_handles(&self) -> Table<'a, MethodHandleItem<'a>> {
        match self.map_section(ItemType::MethodHandle) {
            Some((off, n)) => self.table(off, n),
            None => Table::empty(),
        }
    }

    /// Returns the hidden API data, if the map lists it.
    ///
    /// # Errors
    ///
    /// The errors of [`HiddenApi::parse`].
    pub fn hidden_api(&self) -> Result<Option<HiddenApi<'a>>> {
        match self.map_section(ItemType::HiddenapiClassData) {
            Some((off, _)) => HiddenApi::parse(
                self.data.0,
                usize::try_from(off).unwrap_or(usize::MAX),
                self.header.class_defs_size(),
            )
            .map(Some),
            None => Ok(None),
        }
    }

    /// Returns the type whose descriptor is `descriptor`, by binary search
    /// over the type ids (sorted by descriptor in a conforming file; an
    /// unsorted table may hide a type from this search, which `audit` notes).
    pub fn find_type(&self, descriptor: &[u8]) -> Option<TypeIdx> {
        let types = self.types();
        let (mut lo, mut hi) = (0_usize, types.len());
        while lo < hi {
            let mid = lo.saturating_add(hi.saturating_sub(lo) / 2);
            let d = self
                .type_descriptor(TypeIdx(u32::try_from(mid).ok()?))
                .ok()?;
            match d.raw().cmp(descriptor) {
                Ordering::Equal => return Some(TypeIdx(u32::try_from(mid).ok()?)),
                Ordering::Less => lo = mid.saturating_add(1),
                Ordering::Greater => hi = mid,
            }
        }
        None
    }

    /// Returns the class defined with descriptor `descriptor`, if the file
    /// defines it.
    pub fn class_by_descriptor<'d>(&'d self, descriptor: &[u8]) -> Option<Class<'d, 'a>> {
        let ty = self.find_type(descriptor)?;
        self.classes().find(|c| c.type_idx() == ty)
    }

    /// Returns the code item at `offset` of the data.
    ///
    /// # Errors
    ///
    /// The errors of [`CodeItem::parse`].
    pub fn code_at(&self, offset: u32) -> Result<CodeItem<'a>> {
        CodeItem::parse(self.data.0, usize::try_from(offset).unwrap_or(usize::MAX))
    }

    /// Returns the debug info at `offset` of the data.
    ///
    /// # Errors
    ///
    /// The errors of [`DebugInfo::parse`].
    pub fn debug_info_at(&self, offset: u32) -> Result<DebugInfo<'a>> {
        DebugInfo::parse(self.data.0, usize::try_from(offset).unwrap_or(usize::MAX))
    }

    /// Returns the annotations directory at `offset` of the data.
    ///
    /// # Errors
    ///
    /// The errors of [`AnnotationsDirectory::parse`].
    pub fn annotations_directory_at(&self, offset: u32) -> Result<AnnotationsDirectory<'a>> {
        AnnotationsDirectory::parse(self.data.0, usize::try_from(offset).unwrap_or(usize::MAX))
    }

    /// Returns the encoded array at `offset` of the data.
    ///
    /// # Errors
    ///
    /// The errors of [`EncodedArray::parse`].
    pub fn encoded_array_at(&self, offset: u32, limits: &Limits) -> Result<EncodedArray<'a>> {
        EncodedArray::parse(
            self.data.0,
            usize::try_from(offset).unwrap_or(usize::MAX),
            limits,
        )
    }
}

#[cfg(test)]
mod tests;
