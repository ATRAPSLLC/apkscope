//! Type specifications and type chunks: the flags of every entry of a type,
//! and the entries of one configuration.
//!
//! Source: `ResourceTypes.h` (`ResTable_typeSpec`, `ResTable_type`,
//! `ResTable_sparseTypeEntry`, `offset_from16`, `kResTableTypeMinSize`);
//! `LoadedArsc.cpp` (`VerifyResTableType`, `LoadedPackage::GetEntryOffset`)
//! at `android17-release`.

use core::iter::FusedIterator;

use crate::{
    arsc::{config::ConfigView, entry::Entry},
    blob::Blob,
    error::Result,
    reader::{u16_at, u32_at},
};

/// Spec flag: the entry is public (`SPEC_PUBLIC`).
pub const SPEC_PUBLIC: u32 = 0x4000_0000;
/// Spec flag: the entry is staged API (`SPEC_STAGED_API`).
pub const SPEC_STAGED_API: u32 = 0x2000_0000;
/// Type flag: the offsets are sorted (index, offset) pairs (`FLAG_SPARSE`).
pub const FLAG_SPARSE: u8 = 0x01;
/// Type flag: the offsets are 16-bit, in units of 4 bytes (`FLAG_OFFSET16`).
pub const FLAG_OFFSET16: u8 = 0x02;
/// The offset of an absent entry (`NO_ENTRY`).
pub const NO_ENTRY: u32 = 0xffff_ffff;
/// The size of a type chunk header without its configuration, plus the
/// configuration's size field (`kResTableTypeMinSize`).
pub const TYPE_MIN_SIZE: usize = 24;

fixed_view! {
    /// The header of a type specification. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 8 | chunk header (type `0x0202`) |
    /// | 8 | 1 | `id`: the type id, one-based |
    /// | 9 | 1 | `res0` |
    /// | 10 | 2 | `typesCount` |
    /// | 12 | 4 | `entryCount` |
    ///
    /// The header is followed by `entryCount` 32-bit flags: the
    /// configuration bits an entry varies by, `SPEC_PUBLIC`,
    /// `SPEC_STAGED_API`.
    ///
    /// Source: `ResourceTypes.h`, `ResTable_typeSpec`.
    pub struct TypeSpecHeader, 16, "res table type spec";
}

impl TypeSpecHeader<'_> {
    /// Returns the declared header size.
    pub fn header_size(&self) -> u16 {
        self.field_u16(2)
    }

    /// Returns the declared chunk size.
    pub fn size(&self) -> u32 {
        self.field_u32(4)
    }

    /// Returns the type id.
    pub fn id(&self) -> u8 {
        self.field_u8(8)
    }

    /// Returns the reserved byte.
    pub fn res0(&self) -> u8 {
        self.field_u8(9)
    }

    /// Returns the declared number of type chunks.
    pub fn types_count(&self) -> u16 {
        self.field_u16(10)
    }

    /// Returns the declared entry count.
    pub fn entry_count(&self) -> u32 {
        self.field_u32(12)
    }
}

/// A type specification: its header and its entries' flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeSpec<'a> {
    /// The header.
    header: TypeSpecHeader<'a>,
    /// All the data.
    data: Blob<&'a [u8]>,
    /// The end of the chunk.
    end: usize,
}

impl<'a> TypeSpec<'a> {
    /// Returns the type specification at `offset` of `data`, ending at `end`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`](crate::error::Error::Truncated) if the 16-byte
    /// header is not in the data.
    pub fn parse(data: &'a [u8], offset: usize, end: usize) -> Result<Self> {
        Ok(TypeSpec {
            header: TypeSpecHeader::parse(data, offset)?,
            data: Blob(data),
            end,
        })
    }

    /// Returns the header.
    pub fn header(&self) -> TypeSpecHeader<'a> {
        self.header
    }

    /// Returns the type id.
    pub fn id(&self) -> u8 {
        self.header.id()
    }

    /// Returns the offset of the chunk.
    pub fn offset(&self) -> usize {
        self.header.offset()
    }

    /// Returns the flags of entry `index`, if they lie in the chunk.
    pub fn flags(&self, index: u32) -> Option<u32> {
        if index >= self.header.entry_count() {
            return None;
        }
        let at = self
            .offset()
            .checked_add(usize::from(self.header.header_size()))?
            .checked_add((index as usize).checked_mul(4)?)?;
        if at.checked_add(4)? > self.end {
            return None;
        }
        u32_at(self.data.0, at)
    }
}

fixed_view! {
    /// The header of a type chunk, up to its configuration. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 8 | chunk header (type `0x0201`) |
    /// | 8 | 1 | `id`: the type id, one-based |
    /// | 9 | 1 | `flags` (`FLAG_SPARSE`, `FLAG_OFFSET16`) |
    /// | 10 | 2 | `reserved` |
    /// | 12 | 4 | `entryCount` |
    /// | 16 | 4 | `entriesStart`: from the chunk start |
    /// | 20 | ... | `config`: `ResTable_config` by its own size |
    ///
    /// The header is followed by the offsets: `entryCount` 32-bit offsets,
    /// or 16-bit offsets in units of 4 (`0xffff` for none) with
    /// `FLAG_OFFSET16`, or `entryCount` sorted (index, offset / 4) pairs of
    /// 16 bits with `FLAG_SPARSE`. Offsets are from `entriesStart`.
    ///
    /// Source: `ResourceTypes.h`, `ResTable_type`.
    pub struct TypeHeader, 20, "res table type";
}

impl TypeHeader<'_> {
    /// Returns the declared header size.
    pub fn header_size(&self) -> u16 {
        self.field_u16(2)
    }

    /// Returns the declared chunk size.
    pub fn size(&self) -> u32 {
        self.field_u32(4)
    }

    /// Returns the type id.
    pub fn id(&self) -> u8 {
        self.field_u8(8)
    }

    /// Returns the flags.
    pub fn flags(&self) -> u8 {
        self.field_u8(9)
    }

    /// Returns the reserved field.
    pub fn reserved(&self) -> u16 {
        self.field_u16(10)
    }

    /// Returns the declared entry count.
    pub fn entry_count(&self) -> u32 {
        self.field_u32(12)
    }

    /// Returns the offset of the entries from the chunk start.
    pub fn entries_start(&self) -> u32 {
        self.field_u32(16)
    }
}

/// A type chunk: one configuration's entries of one type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeChunk<'a> {
    /// The header.
    header: TypeHeader<'a>,
    /// The configuration.
    config: ConfigView<'a>,
    /// All the data.
    data: Blob<&'a [u8]>,
    /// The end of the chunk, within the data.
    end: usize,
}

impl<'a> TypeChunk<'a> {
    /// Returns the type chunk at `offset` of `data`, ending at `end`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`](crate::error::Error::Truncated) if the header or
    /// the configuration's size is not in the data.
    pub fn parse(data: &'a [u8], offset: usize, end: usize) -> Result<Self> {
        let header = TypeHeader::parse(data, offset)?;
        let config = ConfigView::parse(data, offset.saturating_add(TypeHeader::SIZE), end)?;
        Ok(TypeChunk {
            header,
            config,
            data: Blob(data),
            end: end.min(data.len()),
        })
    }

    /// Returns the header.
    pub fn header(&self) -> TypeHeader<'a> {
        self.header
    }

    /// Returns the configuration.
    pub fn config(&self) -> ConfigView<'a> {
        self.config
    }

    /// Returns the offset of the chunk.
    pub fn offset(&self) -> usize {
        self.header.offset()
    }

    /// Returns the type id.
    pub fn id(&self) -> u8 {
        self.header.id()
    }

    /// Returns whether the offsets are sparse.
    pub fn is_sparse(&self) -> bool {
        self.header.flags() & FLAG_SPARSE != 0
    }

    /// Returns whether the offsets are 16-bit.
    pub fn is_offset16(&self) -> bool {
        self.header.flags() & FLAG_OFFSET16 != 0
    }

    /// Returns the size of the chunk as the walk saw it.
    fn chunk_size(&self) -> usize {
        self.end.saturating_sub(self.offset())
    }

    /// Returns the offset of the offsets.
    fn offsets(&self) -> usize {
        self.offset()
            .saturating_add(usize::from(self.header.header_size()))
    }

    /// Returns the `i`-th sparse pair: entry index and offset.
    fn sparse_pair(&self, i: u32) -> Option<(u16, u32)> {
        let at = self.offsets().checked_add((i as usize).checked_mul(4)?)?;
        if at.checked_add(4)? > self.end {
            return None;
        }
        let index = u16_at(self.data.0, at)?;
        let offset = u16_at(self.data.0, at.checked_add(2)?)?;
        Some((index, u32::from(offset).saturating_mul(4)))
    }

    /// Returns the offset of entry `index` from `entriesStart`, or `None`
    /// when the type has no such entry (`GetEntryOffset`): sparse types by
    /// binary search over their pairs, 16-bit offsets by `offset_from16`.
    pub fn entry_offset(&self, index: u16) -> Option<u32> {
        let count = self.header.entry_count();
        if self.is_sparse() {
            // `std::lower_bound` over the pairs by entry index.
            let (mut lo, mut hi) = (0_u32, count);
            while lo < hi {
                let mid = lo.saturating_add((hi.saturating_sub(lo)) / 2);
                let (idx, _) = self.sparse_pair(mid)?;
                if idx < index {
                    lo = mid.saturating_add(1);
                } else {
                    hi = mid;
                }
            }
            if lo >= count {
                return None;
            }
            let (idx, offset) = self.sparse_pair(lo)?;
            return (idx == index).then_some(offset);
        }
        if u32::from(index) >= count {
            return None;
        }
        let result = if self.is_offset16() {
            let at = self
                .offsets()
                .checked_add(usize::from(index).checked_mul(2)?)?;
            let raw = u16_at(self.data.0, at)?;
            if raw == 0xffff {
                NO_ENTRY
            } else {
                u32::from(raw).saturating_mul(4)
            }
        } else {
            let at = self
                .offsets()
                .checked_add(usize::from(index).checked_mul(4)?)?;
            u32_at(self.data.0, at)?
        };
        (result != NO_ENTRY).then_some(result)
    }

    /// Returns entry `index`, `None` if the type has none.
    pub fn entry(&self, index: u16) -> Option<Result<Entry<'a>>> {
        let offset = self.entry_offset(index)?;
        Some(self.entry_at(offset, index))
    }

    /// Returns the entry at `offset` from `entriesStart`.
    fn entry_at(&self, offset: u32, index: u16) -> Result<Entry<'a>> {
        Entry::parse(
            self.data.0,
            self.offset(),
            self.chunk_size(),
            self.header.entries_start(),
            offset,
            index,
        )
    }

    /// Returns the entries that exist, in index order (sparse: table order),
    /// each with its index.
    pub fn entries(&self) -> Entries<'a> {
        Entries {
            chunk: *self,
            next: 0,
        }
    }
}

/// The entries of a [`TypeChunk`]. Stream with fixed framing: an entry
/// Android cannot read is an `Err` and the next is still read.
#[derive(Debug, Clone)]
pub struct Entries<'a> {
    /// The type chunk.
    chunk: TypeChunk<'a>,
    /// The next index (or pair, for a sparse type).
    next: u32,
}

impl<'a> Iterator for Entries<'a> {
    type Item = (u16, Result<Entry<'a>>);

    fn next(&mut self) -> Option<Self::Item> {
        let count = self.chunk.header.entry_count().min(0x1_0000);
        while self.next < count {
            let i = self.next;
            self.next = self.next.saturating_add(1);
            if self.chunk.is_sparse() {
                let (index, offset) = self.chunk.sparse_pair(i)?;
                return Some((index, self.chunk.entry_at(offset, index)));
            }
            let index = u16::try_from(i).ok()?;
            if let Some(offset) = self.chunk.entry_offset(index) {
                return Some((index, self.chunk.entry_at(offset, index)));
            }
        }
        None
    }
}

impl FusedIterator for Entries<'_> {}

#[cfg(test)]
mod tests;
