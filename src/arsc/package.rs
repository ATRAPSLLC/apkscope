//! Packages of a resource table and the chunks they hold.
//!
//! Source: `ResourceTypes.h` (`ResTable_package`, `ResTable_lib_header`,
//! `ResTable_lib_entry`, `ResTable_overlayable_header`,
//! `ResTable_overlayable_policy_header`, `ResTable_staged_alias_header`,
//! `ResTable_staged_alias_entry`); `LoadedArsc.cpp` (`LoadedPackage::Load`)
//! at `android17-release`.

use core::{fmt, iter::FusedIterator};

use crate::{
    arsc::{
        types::{TypeChunk, TypeSpec},
        walk::{ChunkWalk, Step},
    },
    blob::Blob,
    error::{Error, Result},
    limits::Limits,
    note::Notes,
    reader::u32_at,
    res::{
        chunk::{
            ChunkHeader, STRING_POOL, TABLE_LIBRARY, TABLE_OVERLAYABLE, TABLE_OVERLAYABLE_POLICY,
            TABLE_STAGED_ALIAS, TABLE_TYPE, TABLE_TYPE_SPEC,
        },
        pool::{PoolStr, StringPool},
        value::ResId,
    },
};

/// The package header's size without `typeIdOffset`: the smallest header
/// Android reads.
pub const PACKAGE_MIN_SIZE: usize = 284;

fixed_view! {
    /// The header of a package, up to `lastPublicKey`. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 8 | chunk header (type `0x0200`) |
    /// | 8 | 4 | `id`: the package id (`0x7f` an app, `0x01` the framework, 0 a shared library) |
    /// | 12 | 256 | `name`: 128 UTF-16 units, NUL-padded |
    /// | 268 | 4 | `typeStrings`: offset of the type names' pool from the chunk |
    /// | 272 | 4 | `lastPublicType` |
    /// | 276 | 4 | `keyStrings`: offset of the entry names' pool from the chunk |
    /// | 280 | 4 | `lastPublicKey` |
    /// | 284 | 4 | `typeIdOffset`, when the header size reaches it |
    ///
    /// Source: `ResourceTypes.h`, `ResTable_package`.
    pub struct PackageHeader, 284, "res table package";
}

impl<'a> PackageHeader<'a> {
    /// Returns the declared header size.
    pub fn header_size(&self) -> u16 {
        self.field_u16(2)
    }

    /// Returns the declared chunk size.
    pub fn size(&self) -> u32 {
        self.field_u32(4)
    }

    /// Returns the package id as stored.
    pub fn id(&self) -> u32 {
        self.field_u32(8)
    }

    /// Returns the name.
    pub fn name(&self) -> FixedName<'a> {
        FixedName {
            units: Blob(self.bytes().get(12..268).unwrap_or(&[])),
        }
    }

    /// Returns the offset of the type names' pool from the chunk.
    pub fn type_strings(&self) -> u32 {
        self.field_u32(268)
    }

    /// Returns `lastPublicType`.
    pub fn last_public_type(&self) -> u32 {
        self.field_u32(272)
    }

    /// Returns the offset of the entry names' pool from the chunk.
    pub fn key_strings(&self) -> u32 {
        self.field_u32(276)
    }

    /// Returns `lastPublicKey`.
    pub fn last_public_key(&self) -> u32 {
        self.field_u32(280)
    }
}

/// A NUL-padded UTF-16 name of fixed length (package and library names,
/// overlayable names and actors).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FixedName<'a> {
    /// The units' bytes.
    units: Blob<&'a [u8]>,
}

impl<'a> FixedName<'a> {
    /// Returns the name in the `len` units at `offset` of `data`.
    pub fn at(data: &'a [u8], offset: usize, len: usize) -> Self {
        let end = offset.saturating_add(len.saturating_mul(2)).min(data.len());
        FixedName {
            units: Blob(data.get(offset..end).unwrap_or(&[])),
        }
    }

    /// Returns the units up to the first NUL (`strnlen16`).
    pub fn units(&self) -> impl Iterator<Item = u16> + 'a {
        self.units
            .0
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .take_while(|&u| u != 0)
    }

    /// Returns the characters; a unit outside a valid UTF-16 sequence is
    /// `U+FFFD`.
    pub fn chars(&self) -> impl Iterator<Item = char> + 'a {
        char::decode_utf16(self.units()).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
    }

    /// Returns whether the name is empty.
    pub fn is_empty(&self) -> bool {
        self.units().next().is_none()
    }

    /// Returns whether the name equals `s`.
    pub fn eq_str(&self, s: &str) -> bool {
        self.chars().eq(s.chars())
    }
}

impl fmt::Display for FixedName<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.chars().try_for_each(|c| fmt::Write::write_char(f, c))
    }
}

/// A package: its header, its pools and its chunks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Package<'a> {
    /// The header.
    header: PackageHeader<'a>,
    /// All the data.
    data: Blob<&'a [u8]>,
    /// The end of the chunk, within the data.
    end: usize,
    /// The type names (`typeStrings`).
    type_pool: Option<StringPool<'a>>,
    /// The entry names (`keyStrings`).
    key_pool: Option<StringPool<'a>>,
}

impl<'a> Package<'a> {
    /// Reads the package chunk at `offset` of `data`, ending at `end`, and
    /// finds its pools as the runtime does: the child pool chunk at
    /// `typeStrings` and the one at `keyStrings`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if the 284-byte
    /// header is not in the data.
    pub fn parse(
        data: &'a [u8],
        offset: usize,
        end: usize,
        limits: &Limits,
        notes: &mut Notes,
    ) -> Result<Self> {
        let header = PackageHeader::parse(data, offset)?;
        let mut package = Package {
            header,
            data: Blob(data),
            end: end.min(data.len()),
            type_pool: None,
            key_pool: None,
        };
        let type_at = offset.saturating_add(header.type_strings() as usize);
        let key_at = offset.saturating_add(header.key_strings() as usize);
        for step in package.walk() {
            let Step::Chunk(chunk) = step else {
                break;
            };
            if chunk.chunk_type() != STRING_POOL {
                continue;
            }
            let size = chunk.size() as usize;
            if chunk.offset() == type_at && package.type_pool.is_none() {
                package.type_pool =
                    StringPool::parse(data, chunk.offset(), size, limits, notes).ok();
            } else if chunk.offset() == key_at && package.key_pool.is_none() {
                package.key_pool =
                    StringPool::parse(data, chunk.offset(), size, limits, notes).ok();
            }
        }
        Ok(package)
    }

    /// Returns the header.
    pub fn header(&self) -> PackageHeader<'a> {
        self.header
    }

    /// Returns the offset of the chunk.
    pub fn offset(&self) -> usize {
        self.header.offset()
    }

    /// Returns the package id as stored.
    pub fn id(&self) -> u32 {
        self.header.id()
    }

    /// Returns the name.
    pub fn name(&self) -> FixedName<'a> {
        self.header.name()
    }

    /// Returns `typeIdOffset` when the header reaches it, else 0.
    pub fn type_id_offset(&self) -> u32 {
        if usize::from(self.header.header_size()) >= PACKAGE_MIN_SIZE.saturating_add(4) {
            u32_at(self.data.0, self.offset().saturating_add(PACKAGE_MIN_SIZE)).unwrap_or(0)
        } else {
            0
        }
    }

    /// Returns the type names' pool, found where `typeStrings` points.
    pub fn type_strings(&self) -> Option<&StringPool<'a>> {
        self.type_pool.as_ref()
    }

    /// Returns the entry names' pool, found where `keyStrings` points.
    pub fn key_strings(&self) -> Option<&StringPool<'a>> {
        self.key_pool.as_ref()
    }

    /// Returns the name of type `id` (`layout`, `raw`): the type pool's
    /// string at `id - 1`, after the ids a shared library's table is offset
    /// by (`typeIdOffset`).
    pub fn type_name(&self, id: u8) -> Option<PoolStr<'a>> {
        let index = u32::from(id)
            .checked_sub(1)?
            .checked_sub(self.type_id_offset())?;
        self.type_pool.as_ref()?.lookup(index).ok()
    }

    /// Returns the walk over the package's chunks, after its header.
    pub fn walk(&self) -> ChunkWalk<'a> {
        let start = self
            .offset()
            .saturating_add(usize::from(self.header.header_size()));
        ChunkWalk::new(self.data.0, start, self.end)
    }

    /// Returns the package's chunks, as the walk yields them.
    pub fn chunks(&self) -> PackageChunks<'a> {
        PackageChunks {
            walk: self.walk(),
            data: self.data,
        }
    }

    /// Returns the type specifications.
    pub fn type_specs(&self) -> impl Iterator<Item = TypeSpec<'a>> + use<'a> {
        self.chunks().filter_map(|c| match c {
            PackageChunk::TypeSpec(s) => Some(s),
            _ => None,
        })
    }

    /// Returns the type chunks, in file order.
    pub fn types(&self) -> impl Iterator<Item = TypeChunk<'a>> + use<'a> {
        self.chunks().filter_map(|c| match c {
            PackageChunk::Type(t) => Some(t),
            _ => None,
        })
    }

    /// Returns the type chunks of type `id`, in file order.
    pub fn types_of(&self, id: u8) -> impl Iterator<Item = TypeChunk<'a>> + use<'a> {
        self.types().filter(move |t| t.id() == id)
    }

    /// Returns the type specification of type `id`: the first, as the
    /// runtime keeps the first.
    pub fn type_spec(&self, id: u8) -> Option<TypeSpec<'a>> {
        self.type_specs().find(|s| s.id() == id)
    }
}

/// One chunk of a package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PackageChunk<'a> {
    /// A string pool (the type or key names, or another).
    Pool(ChunkHeader<'a>),
    /// A type specification.
    TypeSpec(TypeSpec<'a>),
    /// A type chunk.
    Type(TypeChunk<'a>),
    /// A shared library table.
    Library(Library<'a>),
    /// An overlayable declaration with its policies.
    Overlayable(Overlayable<'a>),
    /// Staged aliases.
    StagedAlias(StagedAliases<'a>),
    /// A chunk of another type, or one too short for its header.
    Other(ChunkHeader<'a>),
}

/// The chunks of a [`Package`]. Ends where the runtime's walk ends.
#[derive(Debug, Clone)]
pub struct PackageChunks<'a> {
    /// The walk.
    walk: ChunkWalk<'a>,
    /// All the data.
    data: Blob<&'a [u8]>,
}

impl<'a> Iterator for PackageChunks<'a> {
    type Item = PackageChunk<'a>;

    fn next(&mut self) -> Option<PackageChunk<'a>> {
        let Some(Step::Chunk(c)) = self.walk.next() else {
            return None;
        };
        let data = self.data.0;
        let end = c.offset().saturating_add(c.size() as usize);
        let typed = match c.chunk_type() {
            STRING_POOL => Some(PackageChunk::Pool(c)),
            TABLE_TYPE_SPEC => TypeSpec::parse(data, c.offset(), end)
                .ok()
                .map(PackageChunk::TypeSpec),
            TABLE_TYPE => TypeChunk::parse(data, c.offset(), end)
                .ok()
                .map(PackageChunk::Type),
            TABLE_LIBRARY => Library::parse(data, c, end).ok().map(PackageChunk::Library),
            TABLE_OVERLAYABLE => Overlayable::parse(data, c, end)
                .ok()
                .map(PackageChunk::Overlayable),
            TABLE_STAGED_ALIAS => StagedAliases::parse(data, c, end)
                .ok()
                .map(PackageChunk::StagedAlias),
            _ => None,
        };
        Some(typed.unwrap_or(PackageChunk::Other(c)))
    }
}

impl FusedIterator for PackageChunks<'_> {}

/// A shared library table: package ids assigned to library names.
///
/// | Offset | Size | Field |
/// |---|---|---|
/// | 0 | 8 | chunk header (type `0x0203`) |
/// | 8 | 4 | `count` |
///
/// followed, after the header, by `count` entries of 260 bytes: `packageId`
/// (4) and `packageName` (128 UTF-16 units).
///
/// Source: `ResourceTypes.h`, `ResTable_lib_header`, `ResTable_lib_entry`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Library<'a> {
    /// The chunk header.
    header: ChunkHeader<'a>,
    /// All the data.
    data: Blob<&'a [u8]>,
    /// The end of the chunk.
    end: usize,
}

/// The size of one library entry.
pub const LIBRARY_ENTRY_SIZE: usize = 260;

impl<'a> Library<'a> {
    /// Returns the library chunk whose header is `header`, ending at `end`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if the count is
    /// not in the data.
    pub fn parse(data: &'a [u8], header: ChunkHeader<'a>, end: usize) -> Result<Self> {
        chunk_count(data, header.offset())?;
        Ok(Library {
            header,
            data: Blob(data),
            end,
        })
    }

    /// Returns the chunk header.
    pub fn header(&self) -> ChunkHeader<'a> {
        self.header
    }

    /// Returns the declared count.
    pub fn count(&self) -> u32 {
        u32_at(self.data.0, self.header.offset().saturating_add(8)).unwrap_or(0)
    }

    /// Returns the entries that lie in the chunk: package id and name.
    pub fn entries(&self) -> impl Iterator<Item = (u32, FixedName<'a>)> + 'a {
        let data = self.data.0;
        let start = self
            .header
            .offset()
            .saturating_add(usize::from(self.header.header_size()));
        let fit = self.end.saturating_sub(start) / LIBRARY_ENTRY_SIZE;
        let n = fit.min(self.count() as usize);
        (0..n).filter_map(move |i| {
            let at = start.checked_add(i.checked_mul(LIBRARY_ENTRY_SIZE)?)?;
            Some((
                u32_at(data, at)?,
                FixedName::at(data, at.checked_add(4)?, 128),
            ))
        })
    }
}

/// Reads the 32-bit count after a chunk header.
fn chunk_count(data: &[u8], offset: usize) -> Result<u32> {
    let at = offset.saturating_add(8);
    u32_at(data, at).ok_or(Error::Truncated {
        what: "res table chunk count",
        offset: at,
        needed: 4,
        available: data.len().saturating_sub(at),
    })
}

/// An overlayable declaration: its name and actor, and its policies.
///
/// | Offset | Size | Field |
/// |---|---|---|
/// | 0 | 8 | chunk header (type `0x0204`) |
/// | 8 | 512 | `name`: 256 UTF-16 units |
/// | 520 | 512 | `actor`: 256 UTF-16 units |
///
/// followed by policy chunks (type `0x0205`): chunk header, `policy_flags`
/// (4), `entry_count` (4), then `entry_count` resource ids.
///
/// Source: `ResourceTypes.h`, `ResTable_overlayable_header`,
/// `ResTable_overlayable_policy_header`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overlayable<'a> {
    /// The chunk header.
    header: ChunkHeader<'a>,
    /// All the data.
    data: Blob<&'a [u8]>,
    /// The end of the chunk.
    end: usize,
}

/// The size of an overlayable header.
pub const OVERLAYABLE_HEADER_SIZE: usize = 1032;
/// The size of an overlayable policy header.
pub const POLICY_HEADER_SIZE: usize = 16;

impl<'a> Overlayable<'a> {
    /// Returns the overlayable chunk whose header is `header`, ending at
    /// `end`.
    ///
    /// # Errors
    ///
    /// None: the names are read within the data.
    pub fn parse(data: &'a [u8], header: ChunkHeader<'a>, end: usize) -> Result<Self> {
        Ok(Overlayable {
            header,
            data: Blob(data),
            end,
        })
    }

    /// Returns the chunk header.
    pub fn header(&self) -> ChunkHeader<'a> {
        self.header
    }

    /// Returns the name.
    pub fn name(&self) -> FixedName<'a> {
        FixedName::at(self.data.0, self.header.offset().saturating_add(8), 256)
    }

    /// Returns the actor.
    pub fn actor(&self) -> FixedName<'a> {
        FixedName::at(self.data.0, self.header.offset().saturating_add(520), 256)
    }

    /// Returns the policies: flags and the resource ids they cover, as many
    /// as lie in each policy chunk.
    pub fn policies(&self) -> impl Iterator<Item = (u32, Ids<'a>)> + 'a {
        let data = self.data.0;
        let start = self
            .header
            .offset()
            .saturating_add(usize::from(self.header.header_size()));
        ChunkWalk::new(data, start, self.end).filter_map(move |step| {
            let Step::Chunk(c) = step else {
                return None;
            };
            if c.chunk_type() != TABLE_OVERLAYABLE_POLICY {
                return None;
            }
            let flags = u32_at(data, c.offset().checked_add(8)?)?;
            let count = u32_at(data, c.offset().checked_add(12)?)?;
            let ids = c.offset().checked_add(usize::from(c.header_size()))?;
            let end = c.offset().saturating_add(c.size() as usize);
            Some((flags, Ids::new(data, ids, end, count)))
        })
    }
}

/// Staged aliases: staged ids and the ids they were finalized as.
///
/// | Offset | Size | Field |
/// |---|---|---|
/// | 0 | 8 | chunk header (type `0x0206`) |
/// | 8 | 4 | `count` |
///
/// followed by `count` pairs of `stagedResId` and `finalizedResId`.
///
/// Source: `ResourceTypes.h`, `ResTable_staged_alias_header`,
/// `ResTable_staged_alias_entry`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StagedAliases<'a> {
    /// The chunk header.
    header: ChunkHeader<'a>,
    /// All the data.
    data: Blob<&'a [u8]>,
    /// The end of the chunk.
    end: usize,
}

impl<'a> StagedAliases<'a> {
    /// Returns the staged alias chunk whose header is `header`, ending at
    /// `end`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if the count is
    /// not in the data.
    pub fn parse(data: &'a [u8], header: ChunkHeader<'a>, end: usize) -> Result<Self> {
        chunk_count(data, header.offset())?;
        Ok(StagedAliases {
            header,
            data: Blob(data),
            end,
        })
    }

    /// Returns the chunk header.
    pub fn header(&self) -> ChunkHeader<'a> {
        self.header
    }

    /// Returns the declared count.
    pub fn count(&self) -> u32 {
        u32_at(self.data.0, self.header.offset().saturating_add(8)).unwrap_or(0)
    }

    /// Returns the pairs that lie in the chunk: staged id, finalized id.
    pub fn pairs(&self) -> impl Iterator<Item = (ResId, ResId)> + 'a {
        let data = self.data.0;
        let start = self
            .header
            .offset()
            .saturating_add(usize::from(self.header.header_size()));
        let fit = self.end.saturating_sub(start) / 8;
        let n = fit.min(self.count() as usize);
        (0..n).filter_map(move |i| {
            let at = start.checked_add(i.checked_mul(8)?)?;
            Some((
                ResId(u32_at(data, at)?),
                ResId(u32_at(data, at.checked_add(4)?)?),
            ))
        })
    }
}

/// Resource ids stored one after another, as many as lie in their chunk.
#[derive(Debug, Clone)]
pub struct Ids<'a> {
    /// All the data.
    data: Blob<&'a [u8]>,
    /// Offset of the next id.
    next: usize,
    /// Ids left.
    left: usize,
}

impl<'a> Ids<'a> {
    /// Returns the `count` ids at `offset` of `data`, as many as end by
    /// `end`.
    pub fn new(data: &'a [u8], offset: usize, end: usize, count: u32) -> Self {
        let fit = end.saturating_sub(offset) / 4;
        Ids {
            data: Blob(data),
            next: offset,
            left: fit.min(count as usize),
        }
    }
}

impl Iterator for Ids<'_> {
    type Item = ResId;

    fn next(&mut self) -> Option<ResId> {
        if self.left == 0 {
            return None;
        }
        self.left = self.left.saturating_sub(1);
        let id = u32_at(self.data.0, self.next)?;
        self.next = self.next.saturating_add(4);
        Some(ResId(id))
    }
}

impl FusedIterator for Ids<'_> {}
