//! .NET for Android assembly stores: the managed assemblies of an app, with
//! their debug data and config files, in one file per ABI.
//!
//! | Format | Written by | Where | Index |
//! |---|---|---|---|
//! | 1 | .NET 8 | `assemblies/assemblies.blob` (index store, id 0) and `assemblies/assemblies.<abi>.blob`, names in `assemblies/assemblies.manifest` | in the index store: 32-bit then 64-bit name hashes |
//! | 2 | .NET 9 | `lib/<abi>/libassemblies.<abi>.blob.so`, an ELF library whose `payload` section is the store | per store, 8 or 12 bytes an entry |
//! | 3 | .NET 10, 11 | `lib/<abi>/libassembly-store.so`, an ELF library whose `payload` section is the store; from .NET 11 its `_assembly_store` symbol covers it | per store, 9 or 13 bytes an entry, with an ignore byte |
//!
//! Formats 2 and 3 share their layout: a header, the index, the assembly
//! descriptors, the names (a `u32` length and UTF-8 bytes each) and the
//! data. Their version word also holds the ABI (bits 16 to 23) and a 64-bit
//! flag (bit 31). The width of an index entry is the index size over its
//! entry count: an 8-byte name hash on 64-bit Mono stores (xxHash64) and a
//! 4-byte one otherwise (xxHash32 on 32-bit Mono stores, CRC-32 for
//! CoreCLR), the descriptor index, and in format 3 the ignore byte. Format 1 stores are a set: each
//! holds descriptors of its own assemblies, and the index store (id 0) also
//! the global index; the names are in a text manifest.
//!
//! Offsets in a store count from its first byte. An assembly's image can be
//! compressed: a 12-byte header (magic, descriptor index, size
//! uncompressed) then an LZ4 block (`XALZ`, .NET 8 to 10) or Zstandard
//! frames (`XAZS`, .NET 11). The runtime decompresses only in release
//! builds; [`AssemblyStore::read`] decompresses whenever the magic is
//! present.
//!
//! Sources: dotnet-android `src/native/clr/include/xamarin-app.hh`
//! (`AssemblyStoreHeader`, `AssemblyStoreIndexEntry`,
//! `AssemblyStoreEntryDescriptor`, `CompressedAssemblyHeader`),
//! `src/native/clr/host/assembly-store.cc` (`configure_from_payload`,
//! `get_assembly_data`), `tests/Utilities/AssemblyStore/StoreReader_V2.cs`,
//! `tests/Utilities/AssemblyStore/V1/AssemblyStoreReader.cs`,
//! `AssemblyStoreHashEntry.cs`, `AssemblyStoreManifestEntry.cs`; the
//! writers `src/Xamarin.Android.Build.Tasks/Utilities/AssemblyStore.cs`,
//! `AssemblyStoreGenerator.cs` and `AssemblyCompression.cs` of releases
//! 34.0.154 (.NET 8), 35.0.105 (.NET 9), 36.1.118 (.NET 10) and 37.2.31
//! (.NET 11); the Mono runtime's `embedded-assemblies.cc`
//! (`get_assembly_data`) of the same releases; for the ELF wrapper,
//! `tests/Utilities/AssemblyStore/Utils.cs` (`FindELFPayloadOffsetAndSize`,
//! `TryGetPayloadSymbolOffsetAndSize`, `TryGetOffsetAndSize64`).

use core::{
    iter::FusedIterator,
    ops::{Deref, Range},
};

use goblin::{
    container::{Container, Ctx, Endian},
    elf::{
        Header, SectionHeader, Sym,
        header::{
            EI_CLASS, EI_DATA, ELFCLASS32, ELFCLASS64, ELFDATA2LSB, ELFMAG, ET_DYN, SIZEOF_IDENT,
        },
        section_header::SHN_LORESERVE,
    },
};
use lz4_flex::block::decompress_into;
use ruzstd::{
    decoding::{
        BlockDecodingStrategy, FrameDecoder,
        errors::{FrameDecoderError, ReadFrameHeaderError},
    },
    io::Read,
};
use scroll::Pread;

use crate::{
    error::{Error, Result},
    limits::Limits,
    reader::{u8_at, u32_at, u64_at},
    table::Table,
};

/// The store magic, `XABA`.
pub const MAGIC: u32 = 0x4142_4158;

/// The magic of an LZ4-compressed image, `XALZ`.
pub const LZ4_MAGIC: u32 = 0x5A4C_4158;

/// The magic of a Zstandard-compressed image, `XAZS`.
pub const ZSTD_MAGIC: u32 = 0x535A_4158;

/// The 64-bit flag of the version word.
pub const FLAG_64BIT: u32 = 0x8000_0000;

/// The ABI bits of the version word.
pub const ABI_MASK: u32 = 0x00FF_0000;

/// The format number bits of the version word.
pub const FORMAT_MASK: u32 = 0x0000_FFFF;

/// The size of a compressed image's header.
pub const COMPRESSED_HEADER_SIZE: usize = 12;

fixed_view! {
    /// The header of a store. Fixed view.
    ///
    /// | Offset | Size | Field (formats 2, 3) | Field (format 1) |
    /// |---|---|---|---|
    /// | 0 | 4 | magic `XABA` | magic |
    /// | 4 | 4 | version: format, ABI, 64-bit flag | version (1) |
    /// | 8 | 4 | entry count | local entry count |
    /// | 12 | 4 | index entry count | global entry count |
    /// | 16 | 4 | index size in bytes | store id |
    ///
    /// Source: `xamarin-app.hh`, `AssemblyStoreHeader`;
    /// `V1/AssemblyStoreReader.cs`, `ReadHeader`.
    pub struct StoreHeader, 20, "assembly store header";
}

impl StoreHeader<'_> {
    /// Returns the magic.
    pub fn magic(&self) -> u32 {
        self.field_u32(0)
    }

    /// Returns the version word.
    pub fn version(&self) -> u32 {
        self.field_u32(4)
    }

    /// Returns the number of assemblies (formats 2 and 3), or of this
    /// store's assemblies (format 1).
    pub fn entry_count(&self) -> u32 {
        self.field_u32(8)
    }

    /// Returns the number of index entries (formats 2 and 3), or of global
    /// index entries in each width (format 1).
    pub fn index_entry_count(&self) -> u32 {
        self.field_u32(12)
    }

    /// Returns the size of the index in bytes (formats 2 and 3), or the
    /// store id (format 1).
    pub fn index_size(&self) -> u32 {
        self.field_u32(16)
    }
}

fixed_view! {
    /// An assembly descriptor of a format 2 or 3 store. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 4 | mapping index |
    /// | 4 | 4 | data offset |
    /// | 8 | 4 | data size |
    /// | 12 | 4 | debug data offset (0 if absent) |
    /// | 16 | 4 | debug data size |
    /// | 20 | 4 | config data offset (0 if absent) |
    /// | 24 | 4 | config data size |
    ///
    /// Source: `xamarin-app.hh`, `AssemblyStoreEntryDescriptor`.
    pub struct EntryDescriptor, 28, "assembly store descriptor";
}

impl EntryDescriptor<'_> {
    /// Returns the index into the runtime's array of assemblies.
    pub fn mapping_index(&self) -> u32 {
        self.field_u32(0)
    }

    /// Returns the image's span.
    pub fn data(&self) -> Span {
        Span::new(self.field_u32(4), self.field_u32(8))
    }

    /// Returns the debug data's span.
    pub fn debug(&self) -> Span {
        Span::new(self.field_u32(12), self.field_u32(16))
    }

    /// Returns the config file's span.
    pub fn config(&self) -> Span {
        Span::new(self.field_u32(20), self.field_u32(24))
    }
}

fixed_view! {
    /// An assembly descriptor of a format 1 store. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 4 | data offset |
    /// | 4 | 4 | data size |
    /// | 8 | 4 | debug data offset (0 if absent) |
    /// | 12 | 4 | debug data size |
    /// | 16 | 4 | config data offset (0 if absent) |
    /// | 20 | 4 | config data size |
    ///
    /// Source: `V1/AssemblyStoreAssembly.cs`, its constructor.
    pub struct EntryDescriptorV1, 24, "assembly store descriptor";
}

impl EntryDescriptorV1<'_> {
    /// Returns the image's span.
    pub fn data(&self) -> Span {
        Span::new(self.field_u32(0), self.field_u32(4))
    }

    /// Returns the debug data's span.
    pub fn debug(&self) -> Span {
        Span::new(self.field_u32(8), self.field_u32(12))
    }

    /// Returns the config file's span.
    pub fn config(&self) -> Span {
        Span::new(self.field_u32(16), self.field_u32(20))
    }
}

fixed_view! {
    /// An entry of the global index of a format 1 index store. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 8 | name hash (32-bit hashes widened) |
    /// | 8 | 4 | mapping index |
    /// | 12 | 4 | index in its store |
    /// | 16 | 4 | store id |
    ///
    /// Source: `V1/AssemblyStoreHashEntry.cs`, its constructor.
    pub struct GlobalIndexEntry, 20, "assembly store global index entry";
}

impl GlobalIndexEntry<'_> {
    /// Returns the name hash.
    pub fn name_hash(&self) -> u64 {
        self.field_u64(0)
    }

    /// Returns the index into the runtime's array of assemblies.
    pub fn mapping_index(&self) -> u32 {
        self.field_u32(8)
    }

    /// Returns the assembly's index among its store's descriptors.
    pub fn local_index(&self) -> u32 {
        self.field_u32(12)
    }

    /// Returns the id of the store holding the assembly.
    pub fn store_id(&self) -> u32 {
        self.field_u32(16)
    }
}

/// An offset and size in a store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Span {
    /// Offset from the store's first byte.
    pub offset: u32,
    /// Size in bytes.
    pub size: u32,
}

impl Span {
    /// Returns the span of `size` bytes at `offset`.
    pub const fn new(offset: u32, size: u32) -> Self {
        Span { offset, size }
    }
}

/// The ABI a store is built for, from its version word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StoreAbi {
    /// `arm64-v8a` (`0x00010000`).
    Arm64,
    /// `armeabi-v7a` (`0x00020000`).
    Arm,
    /// `x86_64` (`0x00030000`).
    X86_64,
    /// `x86` (`0x00040000`).
    X86,
}

impl StoreAbi {
    /// Returns the ABI the bits of `version` name.
    pub fn of(version: u32) -> Option<Self> {
        match version & ABI_MASK {
            0x0001_0000 => Some(StoreAbi::Arm64),
            0x0002_0000 => Some(StoreAbi::Arm),
            0x0003_0000 => Some(StoreAbi::X86_64),
            0x0004_0000 => Some(StoreAbi::X86),
            _ => None,
        }
    }

    /// Returns the ABI's directory name under `lib/`.
    pub fn name(self) -> &'static str {
        match self {
            StoreAbi::Arm64 => "arm64-v8a",
            StoreAbi::Arm => "armeabi-v7a",
            StoreAbi::X86_64 => "x86_64",
            StoreAbi::X86 => "x86",
        }
    }
}

/// The width of a format 2 or 3 index entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IndexWidth {
    /// A `u32` hash and the descriptor index (8 bytes).
    Hash32,
    /// A `u32` hash, the descriptor index and the ignore byte (9 bytes).
    Hash32Ignore,
    /// A `u64` hash and the descriptor index (12 bytes).
    Hash64,
    /// A `u64` hash, the descriptor index and the ignore byte (13 bytes).
    Hash64Ignore,
}

impl IndexWidth {
    /// Returns the width of `size` bytes.
    pub fn of(size: u32) -> Option<Self> {
        match size {
            8 => Some(IndexWidth::Hash32),
            9 => Some(IndexWidth::Hash32Ignore),
            12 => Some(IndexWidth::Hash64),
            13 => Some(IndexWidth::Hash64Ignore),
            _ => None,
        }
    }

    /// Returns the entry size in bytes.
    pub fn size(self) -> usize {
        match self {
            IndexWidth::Hash32 => 8,
            IndexWidth::Hash32Ignore => 9,
            IndexWidth::Hash64 => 12,
            IndexWidth::Hash64Ignore => 13,
        }
    }

    /// Returns the size of the hash in bytes.
    fn hash_size(self) -> usize {
        match self {
            IndexWidth::Hash32 | IndexWidth::Hash32Ignore => 4,
            IndexWidth::Hash64 | IndexWidth::Hash64Ignore => 8,
        }
    }

    /// Returns whether the entry ends with the ignore byte.
    fn has_ignore(self) -> bool {
        matches!(self, IndexWidth::Hash32Ignore | IndexWidth::Hash64Ignore)
    }
}

/// An entry of a format 2 or 3 index.
///
/// | Offset | Size | Field |
/// |---|---|---|
/// | 0 | 4 or 8 | name hash |
/// | 4 or 8 | 4 | descriptor index |
/// | 8 or 12 | 1 | ignore (if the width has it) |
///
/// Source: `xamarin-app.hh`, `AssemblyStoreIndexEntry`; `StoreReader_V2.cs`,
/// `Prepare`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IndexEntry {
    /// Offset of the entry in the store.
    pub offset: usize,
    /// The hash of a name, with or without its extension.
    pub name_hash: u64,
    /// The index of the assembly's descriptor.
    pub descriptor_index: u32,
    /// Whether the runtime skips the assembly, if the width has the byte.
    pub ignore: Option<bool>,
}

/// The index of a format 2 or 3 store. Table: entries of the width the
/// header gives, the count clamped to what fits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Index<'a> {
    /// The store.
    data: &'a [u8],
    /// Offset of the first entry.
    offset: usize,
    /// The entry width.
    width: Option<IndexWidth>,
    /// The number of entries that fit.
    len: usize,
    /// The stored count.
    declared: u32,
}

impl<'a> Index<'a> {
    /// Returns the number of entries that fit.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns whether there are no entries.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the stored count.
    pub fn declared_len(&self) -> u32 {
        self.declared
    }

    /// Returns the offset of the first entry.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the entry width.
    pub fn width(&self) -> Option<IndexWidth> {
        self.width
    }

    /// Returns the size of the entries that fit.
    pub fn byte_len(&self) -> usize {
        self.len
            .saturating_mul(self.width.map_or(0, IndexWidth::size))
    }

    /// Returns entry `i`.
    pub fn get(&self, i: usize) -> Option<IndexEntry> {
        let width = self.width?;
        if i >= self.len {
            return None;
        }
        let at = self.offset.saturating_add(i.saturating_mul(width.size()));
        let hash_size = width.hash_size();
        let name_hash = if hash_size == 8 {
            u64_at(self.data, at)?
        } else {
            u64::from(u32_at(self.data, at)?)
        };
        let descriptor_index = u32_at(self.data, at.saturating_add(hash_size))?;
        let ignore = if width.has_ignore() {
            Some(u8_at(self.data, at.saturating_add(hash_size).saturating_add(4))? != 0)
        } else {
            None
        };
        Some(IndexEntry {
            offset: at,
            name_hash,
            descriptor_index,
            ignore,
        })
    }

    /// Returns the entries in order.
    pub fn iter(&self) -> IndexIter<'a> {
        IndexIter {
            index: *self,
            front: 0,
            back: self.len,
        }
    }
}

/// The entries of an [`Index`].
#[derive(Debug, Clone)]
pub struct IndexIter<'a> {
    /// The index.
    index: Index<'a>,
    /// The next entry from the front.
    front: usize,
    /// One past the next entry from the back.
    back: usize,
}

impl Iterator for IndexIter<'_> {
    type Item = IndexEntry;

    fn next(&mut self) -> Option<IndexEntry> {
        if self.front >= self.back {
            return None;
        }
        let e = self.index.get(self.front);
        self.front = self.front.saturating_add(1);
        e
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.back.saturating_sub(self.front);
        (n, Some(n))
    }
}

impl DoubleEndedIterator for IndexIter<'_> {
    fn next_back(&mut self) -> Option<IndexEntry> {
        if self.front >= self.back {
            return None;
        }
        self.back = self.back.saturating_sub(1);
        self.index.get(self.back)
    }
}

impl ExactSizeIterator for IndexIter<'_> {}

impl FusedIterator for IndexIter<'_> {}

/// One assembly of a store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Assembly<'a> {
    /// The index of its descriptor.
    pub index: u32,
    /// The index into the runtime's array of assemblies (formats 2 and 3).
    pub mapping_index: Option<u32>,
    /// The name with its extension (formats 2 and 3; format 1 stores name
    /// their assemblies in the manifest).
    pub name: Option<&'a [u8]>,
    /// The image, possibly compressed.
    pub data: Span,
    /// The debug data, if its offset is not zero.
    pub debug: Option<Span>,
    /// The config file, if its offset is not zero.
    pub config: Option<Span>,
}

/// The compression of an image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Compression {
    /// An LZ4 block (`XALZ`).
    Lz4,
    /// Zstandard frames (`XAZS`).
    Zstd,
}

/// The header of a compressed image.
///
/// | Offset | Size | Field |
/// |---|---|---|
/// | 0 | 4 | magic `XALZ` or `XAZS` |
/// | 4 | 4 | index into the runtime's compressed assembly descriptors |
/// | 8 | 4 | size uncompressed |
///
/// Source: `xamarin-app.hh`, `CompressedAssemblyHeader`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Compressed {
    /// The compression.
    pub kind: Compression,
    /// The index into the runtime's compressed assembly descriptors.
    pub descriptor_index: u32,
    /// The size uncompressed.
    pub uncompressed_size: u32,
}

/// The bytes of an assembly's image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssemblyData<'a, 's> {
    /// Stored as is, borrowed from the store.
    Stored(&'a [u8]),
    /// Decompressed into the caller's buffer.
    Decompressed(&'s [u8]),
}

impl Deref for AssemblyData<'_, '_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            AssemblyData::Stored(b) | AssemblyData::Decompressed(b) => b,
        }
    }
}

/// An assembly store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssemblyStore<'a> {
    /// The store's bytes.
    data: &'a [u8],
    /// Offset of the store in the input.
    base: usize,
    /// The header.
    header: StoreHeader<'a>,
    /// The format number.
    format: u32,
    /// The index entry width (formats 2 and 3, with entries).
    width: Option<IndexWidth>,
}

impl<'a> AssemblyStore<'a> {
    /// Reads the store in `data`: the store itself, or an ELF library that
    /// wraps it (see [`find_in_elf_payload`]).
    ///
    /// # Errors
    ///
    /// [`Error::BadMagic`] without `XABA`; [`Error::Unsupported`] for a
    /// format other than 1, 2 and 3, or a format 1 version other than 1, or
    /// an index entry size other than 8, 9, 12 and 13; [`Error::Malformed`]
    /// for an index size that is not a multiple of its entry count; the
    /// errors of [`find_in_elf_payload`] and of a short header.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let (store, base) = if data.get(..4) == Some(&ELFMAG[..]) {
            let r = find_in_elf_payload(data)?;
            let base = r.start;
            (data.get(r).unwrap_or(&[]), base)
        } else {
            (data, 0)
        };
        let header = StoreHeader::parse(store, 0)?;
        if header.magic() != MAGIC {
            return Err(Error::BadMagic {
                what: "assembly store header",
                offset: base,
            });
        }
        let version = header.version();
        let format = version & FORMAT_MASK;
        let unsupported = Error::Unsupported {
            what: "assembly store version",
            value: u64::from(version),
        };
        let width = match format {
            1 if version == 1 => None,
            2 | 3 => {
                let count = header.index_entry_count();
                let size = header.index_size();
                if count == 0 {
                    None
                } else if size.checked_rem(count) != Some(0) {
                    return Err(Error::Malformed {
                        what: "assembly store index size",
                        offset: base.saturating_add(16),
                    });
                } else {
                    let width = size.checked_div(count).unwrap_or(0);
                    Some(IndexWidth::of(width).ok_or(Error::Unsupported {
                        what: "assembly store index entry size",
                        value: u64::from(width),
                    })?)
                }
            }
            _ => return Err(unsupported),
        };
        Ok(AssemblyStore {
            data: store,
            base,
            header,
            format,
            width,
        })
    }

    /// Returns the store's bytes.
    pub fn bytes(&self) -> &'a [u8] {
        self.data
    }

    /// Returns the offset of the store in the input `parse` was given.
    pub fn base(&self) -> usize {
        self.base
    }

    /// Returns the header.
    pub fn header(&self) -> StoreHeader<'a> {
        self.header
    }

    /// Returns the format number: 1, 2 or 3.
    pub fn format(&self) -> u32 {
        self.format
    }

    /// Returns the ABI the version word names (formats 2 and 3).
    pub fn abi(&self) -> Option<StoreAbi> {
        StoreAbi::of(self.header.version())
    }

    /// Returns whether the version word has the 64-bit flag.
    pub fn is_64bit(&self) -> bool {
        self.header.version() & FLAG_64BIT != 0
    }

    /// Returns the store id of a format 1 store (0 for the index store).
    pub fn store_id(&self) -> Option<u32> {
        (self.format == 1).then(|| self.header.index_size())
    }

    /// Returns the index of a format 2 or 3 store (empty for format 1).
    pub fn index(&self) -> Index<'a> {
        let (declared, size) = if self.format == 1 {
            (0, 0)
        } else {
            (self.header.index_entry_count(), self.header.index_size())
        };
        let offset = StoreHeader::SIZE;
        let room = self.data.len().saturating_sub(offset).min(size as usize);
        let len = self.width.map_or(0, |w| {
            room.checked_div(w.size())
                .unwrap_or(0)
                .min(declared as usize)
        });
        Index {
            data: self.data,
            offset,
            width: self.width,
            len,
            declared,
        }
    }

    /// Returns the descriptors of a format 2 or 3 store (empty for format
    /// 1).
    pub fn descriptors(&self) -> Table<'a, EntryDescriptor<'a>> {
        if self.format == 1 {
            return Table::new(self.data, self.data.len(), 0);
        }
        Table::new(
            self.data,
            self.descriptors_offset(),
            self.header.entry_count(),
        )
    }

    /// Returns the descriptors of a format 1 store (empty for formats 2
    /// and 3).
    pub fn descriptors_v1(&self) -> Table<'a, EntryDescriptorV1<'a>> {
        if self.format != 1 {
            return Table::new(self.data, self.data.len(), 0);
        }
        Table::new(self.data, StoreHeader::SIZE, self.header.entry_count())
    }

    /// Returns the global index of a format 1 index store: the 32-bit
    /// hashes, then the 64-bit ones (both empty for other stores).
    pub fn global_index(
        &self,
    ) -> (
        Table<'a, GlobalIndexEntry<'a>>,
        Table<'a, GlobalIndexEntry<'a>>,
    ) {
        if self.store_id() != Some(0) {
            let none = Table::new(self.data, self.data.len(), 0);
            return (none, none);
        }
        let count = self.header.index_entry_count();
        let first = StoreHeader::SIZE.saturating_add(
            (self.header.entry_count() as usize).saturating_mul(EntryDescriptorV1::SIZE),
        );
        let second = first.saturating_add((count as usize).saturating_mul(GlobalIndexEntry::SIZE));
        (
            Table::new(self.data, first, count),
            Table::new(self.data, second, count),
        )
    }

    /// Returns the offset of the descriptors of a format 2 or 3 store.
    fn descriptors_offset(&self) -> usize {
        StoreHeader::SIZE.saturating_add(self.header.index_size() as usize)
    }

    /// Returns the assemblies in descriptor order. Stream: for formats 2
    /// and 3 a name that does not fit ends it with an error.
    pub fn assemblies(&self) -> Assemblies<'a> {
        let names =
            if self.format == 1 {
                None
            } else {
                let d = self.descriptors();
                Some(d.offset().saturating_add(
                    (d.declared_len() as usize).saturating_mul(EntryDescriptor::SIZE),
                ))
            };
        Assemblies {
            store: *self,
            next: 0,
            names,
            done: false,
        }
    }

    /// Returns the bytes of `span`.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfBounds`] if they do not lie in the store.
    pub fn span(&self, span: Span, what: &'static str) -> Result<&'a [u8]> {
        let start = span.offset as usize;
        let end = start.saturating_add(span.size as usize);
        self.data.get(start..end).ok_or(Error::OutOfBounds {
            what,
            offset: end as u64,
            limit: self.data.len() as u64,
        })
    }

    /// Returns the stored bytes of `assembly`'s image.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfBounds`] if they do not lie in the store.
    pub fn image(&self, assembly: &Assembly<'a>) -> Result<&'a [u8]> {
        self.span(assembly.data, "assembly store image")
    }

    /// Returns the header of `assembly`'s image if it is compressed: the
    /// image starts with `XALZ` or `XAZS`.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfBounds`] for an image outside the store;
    /// [`Error::Truncated`] for a compressed image shorter than its header
    /// (the runtime aborts); [`Error::Malformed`] for a size uncompressed
    /// of zero (the runtime aborts).
    pub fn compression(&self, assembly: &Assembly<'a>) -> Result<Option<Compressed>> {
        let image = self.image(assembly)?;
        let kind = match u32_at(image, 0) {
            Some(LZ4_MAGIC) => Compression::Lz4,
            Some(ZSTD_MAGIC) => Compression::Zstd,
            _ => return Ok(None),
        };
        if image.len() < COMPRESSED_HEADER_SIZE {
            return Err(Error::Truncated {
                what: "compressed assembly header",
                offset: assembly.data.offset as usize,
                needed: COMPRESSED_HEADER_SIZE,
                available: image.len(),
            });
        }
        let uncompressed_size = u32_at(image, 8).unwrap_or(0);
        if uncompressed_size == 0 {
            return Err(Error::Malformed {
                what: "compressed assembly size",
                offset: (assembly.data.offset as usize).saturating_add(8),
            });
        }
        Ok(Some(Compressed {
            kind,
            descriptor_index: u32_at(image, 4).unwrap_or(0),
            uncompressed_size,
        }))
    }

    /// Returns `assembly`'s image, decompressing it into `scratch` when it
    /// is compressed.
    ///
    /// # Errors
    ///
    /// The errors of [`AssemblyStore::compression`];
    /// [`Error::LimitExceeded`] for a size uncompressed, or a Zstandard
    /// window, above [`Limits::inflate_bytes`]; [`Error::Decompress`] for
    /// data that does not decompress to exactly the stated size.
    pub fn read<'s>(
        &self,
        assembly: &Assembly<'a>,
        scratch: &'s mut Vec<u8>,
        limits: &Limits,
    ) -> Result<AssemblyData<'a, 's>> {
        let image = self.image(assembly)?;
        let Some(c) = self.compression(assembly)? else {
            return Ok(AssemblyData::Stored(image));
        };
        if u64::from(c.uncompressed_size) > limits.inflate_bytes {
            return Err(Error::LimitExceeded {
                what: "inflate_bytes",
                limit: limits.inflate_bytes,
            });
        }
        let body = image.get(COMPRESSED_HEADER_SIZE..).unwrap_or(&[]);
        let at = (assembly.data.offset as usize).saturating_add(COMPRESSED_HEADER_SIZE);
        let bad = Error::Decompress {
            what: "assembly image",
            offset: self.base.saturating_add(at),
        };
        let size = c.uncompressed_size as usize;
        scratch.clear();
        scratch.resize(size, 0);
        let written = match c.kind {
            Compression::Lz4 => decompress_into(body, scratch).map_err(|_| bad)?,
            Compression::Zstd => unzstd(body, scratch, limits).map_err(|e| match e {
                Some(limit) => limit,
                None => bad,
            })?,
        };
        if written != size {
            scratch.clear();
            return Err(Error::Decompress {
                what: "assembly image",
                offset: self.base.saturating_add(at),
            });
        }
        Ok(AssemblyData::Decompressed(scratch))
    }
}

/// Decodes the Zstandard frames of `input` into `out`, skipping skippable
/// frames and checking each frame's checksum when it has one, as
/// `ZSTD_decompress` does. Returns the bytes written; the error is
/// `Some` for a window above the limit and `None` for data that does not
/// decode or does not fit.
fn unzstd(
    mut input: &[u8],
    out: &mut [u8],
    limits: &Limits,
) -> core::result::Result<usize, Option<Error>> {
    let mut decoder = FrameDecoder::new();
    decoder.set_max_window_size(limits.inflate_bytes);
    let mut written = 0_usize;
    while !input.is_empty() {
        match decoder.init(&mut input) {
            Ok(()) => {}
            Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                length,
                ..
            })) => {
                input = input.get(length as usize..).ok_or(None)?;
                continue;
            }
            Err(FrameDecoderError::WindowSizeTooBig { .. }) => {
                return Err(Some(Error::LimitExceeded {
                    what: "inflate_bytes",
                    limit: limits.inflate_bytes,
                }));
            }
            Err(_) => return Err(None),
        }
        loop {
            decoder
                .decode_blocks(&mut input, BlockDecodingStrategy::UptoBytes(1 << 20))
                .map_err(|_| None)?;
            let rest = out.get_mut(written..).unwrap_or(&mut []);
            let n = decoder.read(rest).map_err(|_| None)?;
            written = written.saturating_add(n);
            if decoder.can_collect() != 0 {
                return Err(None);
            }
            if decoder.is_finished() {
                break;
            }
        }
        if let (Some(stored), Some(computed)) = (
            decoder.get_checksum_from_data(),
            decoder.get_calculated_checksum(),
        ) && stored != computed
        {
            return Err(None);
        }
    }
    Ok(written)
}

/// The dynamic symbol that covers the store in the ELF wrapper.
pub const PAYLOAD_SYMBOL: &[u8] = b"_assembly_store";

/// The section that holds the store when the symbol is absent.
pub const PAYLOAD_SECTION: &[u8] = b"payload";

/// The section of the dynamic symbols.
const DYNSYM: &[u8] = b".dynsym";

/// The section headers of an ELF shared library, read one at a time.
#[derive(Debug, Clone, Copy)]
struct Elf<'a> {
    /// The file.
    data: &'a [u8],
    /// The class and byte order.
    ctx: Ctx,
    /// Offset of the first section header.
    offset: usize,
    /// The stride of the section headers.
    stride: usize,
    /// The number of section headers.
    count: usize,
    /// The index of the section names.
    names: usize,
}

impl<'a> Elf<'a> {
    /// Reads the header of `data`, which must be a little-endian shared
    /// object of either class. The identification is checked before goblin
    /// reads the header, so goblin's own error values (which format text)
    /// are never built.
    fn parse(data: &'a [u8]) -> Result<Self> {
        if data.get(..4) != Some(&ELFMAG[..]) {
            return Err(Error::BadMagic {
                what: "elf header",
                offset: 0,
            });
        }
        if data.len() < SIZEOF_IDENT {
            return Err(truncated("elf header", 0, SIZEOF_IDENT, data));
        }
        let class = u8_at(data, EI_CLASS).unwrap_or(0);
        let container = match class {
            ELFCLASS64 => Container::Big,
            ELFCLASS32 => Container::Little,
            other => {
                return Err(Error::Unsupported {
                    what: "elf class",
                    value: u64::from(other),
                });
            }
        };
        let encoding = u8_at(data, EI_DATA).unwrap_or(0);
        if encoding != ELFDATA2LSB {
            return Err(Error::Unsupported {
                what: "elf data encoding",
                value: u64::from(encoding),
            });
        }
        let ctx = Ctx::new(container, Endian::Little);
        let header: Header = data
            .pread_with(0, Endian::Little)
            .map_err(|_| truncated("elf header", 0, Header::size(ctx), data))?;
        if header.e_type != ET_DYN {
            return Err(Error::Unsupported {
                what: "elf object type",
                value: u64::from(header.e_type),
            });
        }
        let stride = usize::from(header.e_shentsize);
        let count = usize::from(header.e_shnum);
        if count != 0 && stride < SectionHeader::size(ctx) {
            return Err(Error::Malformed {
                what: "elf section header size",
                offset: if container.is_big() { 58 } else { 46 },
            });
        }
        let offset = usize::try_from(header.e_shoff).map_err(|_| Error::OutOfBounds {
            what: "elf section headers",
            offset: header.e_shoff,
            limit: data.len() as u64,
        })?;
        Ok(Elf {
            data,
            ctx,
            offset,
            stride,
            count,
            names: usize::from(header.e_shstrndx),
        })
    }

    /// Returns section header `i`.
    fn section(&self, i: usize) -> Result<SectionHeader> {
        let at = self.offset.saturating_add(i.saturating_mul(self.stride));
        self.data.pread_with(at, self.ctx).map_err(|_| {
            truncated(
                "elf section header",
                at,
                SectionHeader::size(self.ctx),
                self.data,
            )
        })
    }

    /// Returns the bytes of `section`.
    fn bytes(&self, section: &SectionHeader, what: &'static str) -> Result<&'a [u8]> {
        range(self.data, section.sh_offset, section.sh_size, what)
            .map(|r| self.data.get(r).unwrap_or(&[]))
    }

    /// Returns the NUL-terminated name at `at` of the string section
    /// `strings`.
    fn string(&self, strings: &SectionHeader, at: usize) -> Result<&'a [u8]> {
        let bytes = self.bytes(strings, "elf string table")?;
        let tail = bytes.get(at..).ok_or(Error::OutOfBounds {
            what: "elf string",
            offset: at as u64,
            limit: bytes.len() as u64,
        })?;
        let end = tail.iter().position(|&b| b == 0).ok_or(Error::Malformed {
            what: "elf string",
            offset: usize::try_from(strings.sh_offset).unwrap_or(usize::MAX),
        })?;
        Ok(tail.get(..end).unwrap_or(&[]))
    }

    /// Returns the first section named `name`.
    fn section_named(&self, name: &[u8]) -> Result<Option<SectionHeader>> {
        if self.names >= self.count {
            return Ok(None);
        }
        let names = self.section(self.names)?;
        for i in 0..self.count {
            let s = self.section(i)?;
            if self.string(&names, s.sh_name).is_ok_and(|n| n == name) {
                return Ok(Some(s));
            }
        }
        Ok(None)
    }

    /// Looks for the payload symbol among the dynamic symbols: `Ok(None)`
    /// if it is absent, its span if it lies in its section, and an error if
    /// it does not.
    fn payload_symbol(&self) -> Result<Option<Range<usize>>> {
        let Some(dynsym) = self.section_named(DYNSYM)? else {
            return Ok(None);
        };
        let link = dynsym.sh_link as usize;
        if link >= self.count {
            return Ok(None);
        }
        let strings = self.section(link)?;
        let symbols = self.bytes(&dynsym, "elf dynamic symbols")?;
        let size = Sym::size(self.ctx.container);
        for i in 0..symbols.len().checked_div(size).unwrap_or(0) {
            let sym: Sym = symbols
                .pread_with(i.saturating_mul(size), self.ctx)
                .map_err(|_| truncated("elf symbol", i.saturating_mul(size), size, symbols))?;
            if self.string(&strings, sym.st_name).ok() != Some(PAYLOAD_SYMBOL) {
                continue;
            }
            return self.symbol_span(&sym).map(Some);
        }
        Ok(None)
    }

    /// Returns the bytes `sym` covers in its section; a size of zero covers
    /// the rest of the section.
    fn symbol_span(&self, sym: &Sym) -> Result<Range<usize>> {
        let bad = Error::Malformed {
            what: "elf _assembly_store symbol",
            offset: 0,
        };
        let index = sym.st_shndx;
        if index == 0 || index >= SHN_LORESERVE as usize || index >= self.count {
            return Err(bad);
        }
        let section = self.section(index)?;
        let Some(within) = sym.st_value.checked_sub(section.sh_addr) else {
            return Err(bad);
        };
        if within >= section.sh_size {
            return Err(bad);
        }
        let available = section.sh_size.saturating_sub(within);
        if sym.st_size > available {
            return Err(bad);
        }
        let size = if sym.st_size == 0 {
            available
        } else {
            sym.st_size
        };
        range(
            self.data,
            section.sh_offset.saturating_add(within),
            size,
            "elf _assembly_store symbol",
        )
    }
}

/// Returns the truncation of a `needed`-byte structure at `at` of `data`.
fn truncated(what: &'static str, at: usize, needed: usize, data: &[u8]) -> Error {
    Error::Truncated {
        what,
        offset: at,
        needed,
        available: data.len().saturating_sub(at),
    }
}

/// Returns `offset..offset + size` if it lies in `data`.
fn range(data: &[u8], offset: u64, size: u64, what: &'static str) -> Result<Range<usize>> {
    let end = offset.saturating_add(size);
    if end > data.len() as u64 {
        return Err(Error::OutOfBounds {
            what,
            offset: end,
            limit: data.len() as u64,
        });
    }
    Ok(offset as usize..end as usize)
}

/// Returns the bytes of the assembly store an ELF shared library wraps:
/// those the dynamic symbol `_assembly_store` covers in its section (all
/// the rest of the section when its size is zero), or, without that
/// symbol, the section named `payload`. The library must be a
/// little-endian shared object of either class; its structures are read
/// with goblin, one at a time.
///
/// # Errors
///
/// [`Error::BadMagic`] for data that is not ELF; [`Error::Unsupported`]
/// for a big-endian file, an unknown class or an object that is not a
/// shared library; [`Error::Malformed`] when the symbol is present but
/// lies outside its section; [`Error::NotFound`] when neither the symbol
/// nor the section is present; [`Error::Truncated`] and
/// [`Error::OutOfBounds`] for headers, tables or the payload that do not
/// lie in the file.
pub fn find_in_elf_payload(data: &[u8]) -> Result<Range<usize>> {
    let elf = Elf::parse(data)?;
    if let Some(span) = elf.payload_symbol()? {
        return Ok(span);
    }
    let section = elf.section_named(PAYLOAD_SECTION)?.ok_or(Error::NotFound {
        what: "assembly store payload",
    })?;
    range(
        data,
        section.sh_offset,
        section.sh_size,
        "elf payload section",
    )
}

/// The assemblies of a store. Stream.
#[derive(Debug, Clone)]
pub struct Assemblies<'a> {
    /// The store.
    store: AssemblyStore<'a>,
    /// The next descriptor index.
    next: u32,
    /// Offset of the next name (formats 2 and 3).
    names: Option<usize>,
    /// Whether the stream has ended.
    done: bool,
}

impl<'a> Iterator for Assemblies<'a> {
    type Item = Result<Assembly<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let i = self.next;
        let some = |s: Span| (s.offset != 0).then_some(s);
        let item = if let Some(at) = self.names {
            let d = self.store.descriptors().get(i as usize);
            let Some(d) = d else {
                self.done = true;
                return (i < self.store.header.entry_count()).then(|| {
                    Err(Error::Truncated {
                        what: "assembly store descriptor",
                        offset: self
                            .store
                            .descriptors_offset()
                            .saturating_add((i as usize).saturating_mul(EntryDescriptor::SIZE)),
                        needed: EntryDescriptor::SIZE,
                        available: 0,
                    })
                });
            };
            let data = self.store.data;
            let name = u32_at(data, at)
                .and_then(|len| {
                    let start = at.saturating_add(4);
                    data.get(start..start.saturating_add(len as usize))
                })
                .ok_or(Error::Truncated {
                    what: "assembly store name",
                    offset: at,
                    needed: 4,
                    available: data.len().saturating_sub(at),
                });
            match name {
                Ok(name) => {
                    self.names = Some(at.saturating_add(4).saturating_add(name.len()));
                    Ok(Assembly {
                        index: i,
                        mapping_index: Some(d.mapping_index()),
                        name: Some(name),
                        data: d.data(),
                        debug: some(d.debug()),
                        config: some(d.config()),
                    })
                }
                Err(e) => Err(e),
            }
        } else {
            let Some(d) = self.store.descriptors_v1().get(i as usize) else {
                self.done = true;
                return (i < self.store.header.entry_count()).then(|| {
                    Err(Error::Truncated {
                        what: "assembly store descriptor",
                        offset: StoreHeader::SIZE
                            .saturating_add((i as usize).saturating_mul(EntryDescriptorV1::SIZE)),
                        needed: EntryDescriptorV1::SIZE,
                        available: 0,
                    })
                });
            };
            Ok(Assembly {
                index: i,
                mapping_index: None,
                name: None,
                data: d.data(),
                debug: some(d.debug()),
                config: some(d.config()),
            })
        };
        self.next = self.next.saturating_add(1);
        if item.is_err() || self.next >= self.store.header.entry_count() {
            self.done = true;
        }
        Some(item)
    }
}

impl FusedIterator for Assemblies<'_> {}

/// A line of a format 1 store manifest
/// (`assemblies/assemblies.manifest`).
///
/// | Field | Content |
/// |---|---|
/// | 1 | 32-bit name hash, hexadecimal with `0x` |
/// | 2 | 64-bit name hash, hexadecimal with `0x` |
/// | 3 | store id, decimal |
/// | 4 | index in the store, decimal |
/// | 5 | name |
///
/// Source: .NET 8 `AssemblyStore.cs` (`WriteIndex`);
/// `V1/AssemblyStoreManifestEntry.cs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ManifestEntry<'a> {
    /// The 32-bit name hash.
    pub hash32: u32,
    /// The 64-bit name hash.
    pub hash64: u64,
    /// The id of the store holding the assembly.
    pub store_id: u32,
    /// The assembly's index among its store's descriptors.
    pub index: u32,
    /// The name, without its extension.
    pub name: &'a [u8],
}

/// The entries of a format 1 store manifest, after its heading line.
/// Stream: a line that does not have five fields, or whose numbers do not
/// parse, is an error for that line only.
#[derive(Debug, Clone)]
pub struct StoreManifest<'a> {
    /// The lines not read yet.
    rest: &'a [u8],
    /// Offset of `rest` in the manifest.
    offset: usize,
}

impl<'a> StoreManifest<'a> {
    /// Returns the entries of the manifest `data`.
    pub fn new(data: &'a [u8]) -> Self {
        let first = data
            .iter()
            .position(|&b| b == b'\n')
            .map_or(data.len(), |i| i.saturating_add(1));
        StoreManifest {
            rest: data.get(first..).unwrap_or(&[]),
            offset: first,
        }
    }
}

impl<'a> Iterator for StoreManifest<'a> {
    type Item = Result<ManifestEntry<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.rest.is_empty() {
                return None;
            }
            let end = self
                .rest
                .iter()
                .position(|&b| b == b'\n')
                .unwrap_or(self.rest.len());
            let line = self.rest.get(..end).unwrap_or(&[]);
            let at = self.offset;
            let next = end.saturating_add(1).min(self.rest.len());
            self.rest = self.rest.get(next..).unwrap_or(&[]);
            self.offset = self.offset.saturating_add(next);
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let mut fields = line.split(|&b| b == b' ').filter(|f| !f.is_empty());
            let Some(first) = fields.next() else {
                continue;
            };
            let bad = Error::Malformed {
                what: "assembly store manifest line",
                offset: at,
            };
            let (Some(h64), Some(id), Some(index), Some(name), None) = (
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
            ) else {
                return Some(Err(bad));
            };
            let entry = (|| {
                Some(ManifestEntry {
                    hash32: u32::try_from(hex(first)?).ok()?,
                    hash64: hex(h64)?,
                    store_id: decimal(id)?,
                    index: decimal(index)?,
                    name,
                })
            })();
            return Some(entry.ok_or(bad));
        }
    }
}

impl FusedIterator for StoreManifest<'_> {}

/// Parses hexadecimal digits, with or without `0x`.
fn hex(field: &[u8]) -> Option<u64> {
    let digits = field.strip_prefix(b"0x").unwrap_or(field);
    if digits.is_empty() || digits.len() > 16 {
        return None;
    }
    digits.iter().try_fold(0_u64, |v, &b| {
        let d = char::from(b).to_digit(16)?;
        Some(v << 4 | u64::from(d))
    })
}

/// Parses decimal digits into a `u32`.
fn decimal(field: &[u8]) -> Option<u32> {
    if field.is_empty() {
        return None;
    }
    field.iter().try_fold(0_u32, |v, &b| {
        let d = char::from(b).to_digit(10)?;
        v.checked_mul(10)?.checked_add(d)
    })
}

#[cfg(test)]
mod tests;
