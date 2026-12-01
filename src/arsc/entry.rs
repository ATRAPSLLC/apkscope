//! Entries of a type chunk: simple, compact and map entries, and the items
//! of a map.
//!
//! Source: `ResourceTypes.h` (`ResTable_entry` with its `Full` and
//! `Compact` forms, `ResTable_map_entry`, `ResTable_map`); `LoadedArsc.cpp`
//! (`VerifyResTableEntry`) at `android17-release`.

use core::{iter::FusedIterator, result};

use crate::{
    blob::Blob,
    error::{Error, Result},
    reader::{u16_at, u32_at},
    res::value::{ResId, ResValue, Value},
};

/// Entry flag: the entry is a map (`FLAG_COMPLEX`).
pub const FLAG_COMPLEX: u16 = 0x0001;
/// Entry flag: the entry is public (`FLAG_PUBLIC`).
pub const FLAG_PUBLIC: u16 = 0x0002;
/// Entry flag: the entry may be overridden (`FLAG_WEAK`).
pub const FLAG_WEAK: u16 = 0x0004;
/// Entry flag: the entry is compact, 8 bytes with its value inline
/// (`FLAG_COMPACT`, Android 14).
pub const FLAG_COMPACT: u16 = 0x0008;
/// Entry flag: the entry uses feature flags (`FLAG_USES_FEATURE_FLAGS`,
/// Android 16).
pub const FLAG_USES_FEATURE_FLAGS: u16 = 0x0010;

/// Map key `ATTR_TYPE`: the attribute's type mask.
pub const ATTR_TYPE: u32 = 0x0100_0000;
/// Map key `ATTR_MIN`.
pub const ATTR_MIN: u32 = 0x0100_0001;
/// Map key `ATTR_MAX`.
pub const ATTR_MAX: u32 = 0x0100_0002;
/// Map key `ATTR_L10N`.
pub const ATTR_L10N: u32 = 0x0100_0003;
/// Map key `ATTR_OTHER` (plural `other`).
pub const ATTR_OTHER: u32 = 0x0100_0004;
/// Map key `ATTR_ZERO` (plural `zero`).
pub const ATTR_ZERO: u32 = 0x0100_0005;
/// Map key `ATTR_ONE` (plural `one`).
pub const ATTR_ONE: u32 = 0x0100_0006;
/// Map key `ATTR_TWO` (plural `two`).
pub const ATTR_TWO: u32 = 0x0100_0007;
/// Map key `ATTR_FEW` (plural `few`).
pub const ATTR_FEW: u32 = 0x0100_0008;
/// Map key `ATTR_MANY` (plural `many`).
pub const ATTR_MANY: u32 = 0x0100_0009;

fixed_view! {
    /// The header of a full entry. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 2 | `size`: bytes of this header (8, or 16 for a map entry) |
    /// | 2 | 2 | `flags` (`FLAG_*`) |
    /// | 4 | 4 | `key`: index into the package's key strings |
    ///
    /// A compact entry has the same size and `flags` at the same place, with
    /// `key` (16 bits) at 0 and the value's data at 4; its data type is
    /// `flags >> 8`.
    ///
    /// Source: `ResourceTypes.h`, `ResTable_entry`.
    pub struct EntryHeader, 8, "res table entry";
}

impl EntryHeader<'_> {
    /// Returns the `size` field of a full entry (the key of a compact one).
    pub fn size(&self) -> u16 {
        self.field_u16(0)
    }

    /// Returns the flags.
    pub fn flags(&self) -> u16 {
        self.field_u16(2)
    }

    /// Returns the `key` field of a full entry (the data of a compact one).
    pub fn key(&self) -> u32 {
        self.field_u32(4)
    }
}

fixed_view! {
    /// One item of a map entry. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 4 | `name`: the attribute or key (`ATTR_*` for internal keys) |
    /// | 4 | 8 | `value`: `Res_value` |
    ///
    /// Source: `ResourceTypes.h`, `ResTable_map`.
    pub struct MapItem, 12, "res table map";
}

impl<'a> MapItem<'a> {
    /// Returns the key.
    pub fn name(&self) -> ResId {
        ResId(self.field_u32(0))
    }

    /// Returns the value.
    pub fn value(&self) -> ResValue<'a> {
        self.field_view(4)
    }
}

/// Why an entry cannot be read (`VerifyResTableEntry`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EntryFault {
    /// The entry's offset is not a multiple of 4.
    Unaligned,
    /// The entry does not fit the chunk.
    PastChunk,
    /// The entry's size field is below 8.
    TooSmall,
    /// A simple entry's value does not fit the chunk.
    ValuePastChunk,
    /// A simple entry's value size is below 8.
    ValueTooSmall,
    /// A map's items start at an offset not a multiple of 4.
    MapUnaligned,
    /// A map's count runs past the chunk.
    MapPastChunk,
}

impl EntryFault {
    /// Returns the field the fault concerns, for an [`Error`].
    fn what(self) -> &'static str {
        match self {
            EntryFault::Unaligned => "res entry offset (unaligned)",
            EntryFault::PastChunk => "res entry (past its chunk)",
            EntryFault::TooSmall => "res entry size (below 8)",
            EntryFault::ValuePastChunk => "res entry value (past its chunk)",
            EntryFault::ValueTooSmall => "res entry value size (below 8)",
            EntryFault::MapUnaligned => "res map entries (unaligned)",
            EntryFault::MapPastChunk => "res map count (past its chunk)",
        }
    }
}

/// The value of a simple or compact entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EntryValue {
    /// The data type.
    pub data_type: u8,
    /// The data.
    pub data: u32,
    /// The declared size of the `Res_value` (8 for a compact entry).
    pub size: u16,
    /// Offset of the value (of the entry, for a compact one).
    pub offset: usize,
}

impl EntryValue {
    /// Returns the value decoded.
    pub fn value(&self) -> Value {
        Value::new(self.data_type, self.data)
    }
}

/// An entry of a type chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry<'a> {
    /// The header.
    header: EntryHeader<'a>,
    /// All the data.
    data: Blob<&'a [u8]>,
    /// The entry's index in its type.
    index: u16,
    /// The end of the type chunk.
    chunk_end: usize,
}

impl<'a> Entry<'a> {
    /// Reads entry `index` of a type chunk at `chunk` with `size` bytes,
    /// whose entries start `entries_start` bytes into it, at `offset` from
    /// there, as `VerifyResTableEntry` checks it.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] with the [`EntryFault`] that stops Android.
    pub fn parse(
        data: &'a [u8],
        chunk: usize,
        size: usize,
        entries_start: u32,
        offset: u32,
        index: u16,
    ) -> Result<Self> {
        let relative = Self::check(data, chunk, size, entries_start, offset).map_err(|f| {
            Error::Malformed {
                what: f.what(),
                offset: chunk
                    .saturating_add(entries_start as usize)
                    .saturating_add(offset as usize),
            }
        })?;
        let at = chunk.saturating_add(relative);
        Ok(Entry {
            header: EntryHeader::parse(data, at)?,
            data: Blob(data),
            index,
            chunk_end: chunk.saturating_add(size),
        })
    }

    /// Runs `VerifyResTableEntry` on the entry `offset` bytes after
    /// `entries_start` in a chunk at `chunk` of `size` bytes, and returns
    /// its offset from the chunk.
    ///
    /// # Errors
    ///
    /// The first [`EntryFault`] in Android's order.
    pub fn check(
        data: &[u8],
        chunk: usize,
        size: usize,
        entries_start: u32,
        offset: u32,
    ) -> result::Result<usize, EntryFault> {
        if offset & 3 != 0 {
            return Err(EntryFault::Unaligned);
        }
        let Some(offset) = offset.checked_add(entries_start) else {
            return Err(EntryFault::PastChunk);
        };
        let offset = offset as usize;
        if size < 8 || offset > size.saturating_sub(8) {
            return Err(EntryFault::PastChunk);
        }
        let at = chunk.saturating_add(offset);
        let header = EntryHeader::parse(data, at).map_err(|_| EntryFault::PastChunk)?;
        let compact = header.flags() & FLAG_COMPACT != 0;
        let entry_size = if compact {
            8
        } else {
            usize::from(header.size())
        };
        if entry_size < 8 {
            return Err(EntryFault::TooSmall);
        }
        if entry_size > size || offset > size.saturating_sub(entry_size) {
            return Err(EntryFault::PastChunk);
        }
        if compact {
            return Ok(offset);
        }
        let after = offset.saturating_add(entry_size);
        if entry_size < 16 {
            if after > size.saturating_sub(8) {
                return Err(EntryFault::ValuePastChunk);
            }
            let value_size = usize::from(u16_at(data, chunk.saturating_add(after)).unwrap_or(0));
            if value_size < 8 {
                return Err(EntryFault::ValueTooSmall);
            }
            if value_size > size || after > size.saturating_sub(value_size) {
                return Err(EntryFault::ValuePastChunk);
            }
        } else {
            if after & 3 != 0 {
                return Err(EntryFault::MapUnaligned);
            }
            let count = u32_at(data, at.saturating_add(12)).unwrap_or(0) as usize;
            if count > size.saturating_sub(after) / 12 {
                return Err(EntryFault::MapPastChunk);
            }
        }
        Ok(offset)
    }

    /// Returns the offset of the entry.
    pub fn offset(&self) -> usize {
        self.header.offset()
    }

    /// Returns the entry's index in its type.
    pub fn index(&self) -> u16 {
        self.index
    }

    /// Returns the header.
    pub fn header(&self) -> EntryHeader<'a> {
        self.header
    }

    /// Returns the flags.
    pub fn flags(&self) -> u16 {
        self.header.flags()
    }

    /// Returns whether the entry is compact.
    pub fn is_compact(&self) -> bool {
        self.flags() & FLAG_COMPACT != 0
    }

    /// Returns whether the entry is a map (and not compact).
    pub fn is_map(&self) -> bool {
        self.flags() & FLAG_COMPLEX != 0 && !self.is_compact()
    }

    /// Returns whether the entry is public.
    pub fn is_public(&self) -> bool {
        self.flags() & FLAG_PUBLIC != 0
    }

    /// Returns whether the entry is weak.
    pub fn is_weak(&self) -> bool {
        self.flags() & FLAG_WEAK != 0
    }

    /// Returns the size of the entry's header (8 for a compact entry).
    pub fn size(&self) -> usize {
        if self.is_compact() {
            8
        } else {
            usize::from(self.header.size())
        }
    }

    /// Returns the key's index into the package's key strings.
    pub fn key(&self) -> u32 {
        if self.is_compact() {
            u32::from(self.header.size())
        } else {
            self.header.key()
        }
    }

    /// Returns the value of a simple or compact entry, `None` for a map.
    pub fn value(&self) -> Option<EntryValue> {
        if self.is_compact() {
            return Some(EntryValue {
                data_type: (self.flags() >> 8) as u8,
                data: self.header.key(),
                size: 8,
                offset: self.offset(),
            });
        }
        if self.is_map() {
            return None;
        }
        let at = self.offset().saturating_add(self.size());
        let v = ResValue::parse(self.data.0, at).ok()?;
        Some(EntryValue {
            data_type: v.data_type(),
            data: v.data(),
            size: v.size(),
            offset: at,
        })
    }

    /// Returns the map of a map entry, `None` otherwise.
    pub fn map(&self) -> Option<MapEntry<'a>> {
        if !self.is_map() {
            return None;
        }
        let at = self.offset();
        let parent = u32_at(self.data.0, at.saturating_add(8))?;
        let count = u32_at(self.data.0, at.saturating_add(12))?;
        Some(MapEntry {
            data: self.data,
            parent: ResId(parent),
            count,
            items: at.saturating_add(self.size()),
            chunk_end: self.chunk_end,
        })
    }
}

/// The map of a map entry: its parent and its items.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapEntry<'a> {
    /// All the data.
    data: Blob<&'a [u8]>,
    /// The parent (`ResTable_map_entry::parent`), zero for none.
    parent: ResId,
    /// The declared item count.
    count: u32,
    /// Offset of the first item.
    items: usize,
    /// The end of the type chunk.
    chunk_end: usize,
}

impl<'a> MapEntry<'a> {
    /// Returns the parent, `None` when zero.
    pub fn parent(&self) -> Option<ResId> {
        (self.parent.0 != 0).then_some(self.parent)
    }

    /// Returns the declared item count.
    pub fn len(&self) -> u32 {
        self.count
    }

    /// Returns whether the map has no item.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns the items. Stream with fixed framing: an item past the chunk
    /// is an `Err`.
    pub fn items(&self) -> MapItems<'a> {
        MapItems {
            map: *self,
            next: 0,
        }
    }

    /// Returns the first item whose key is `name`.
    pub fn item(&self, name: ResId) -> Option<MapItem<'a>> {
        self.items()
            .filter_map(Result::ok)
            .find(|i| i.name() == name)
    }
}

/// The items of a [`MapEntry`].
#[derive(Debug, Clone)]
pub struct MapItems<'a> {
    /// The map.
    map: MapEntry<'a>,
    /// The next index.
    next: u32,
}

impl<'a> Iterator for MapItems<'a> {
    type Item = Result<MapItem<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next >= self.map.count {
            return None;
        }
        let at = self
            .map
            .items
            .saturating_add((self.next as usize).saturating_mul(MapItem::SIZE));
        self.next = self.next.saturating_add(1);
        if at.saturating_add(MapItem::SIZE) > self.map.chunk_end {
            return Some(Err(Error::OutOfBounds {
                what: "res map item",
                offset: at as u64,
                limit: self.map.chunk_end as u64,
            }));
        }
        Some(MapItem::parse(self.map.data.0, at))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.map.count.saturating_sub(self.next) as usize;
        (n, Some(n))
    }
}

impl ExactSizeIterator for MapItems<'_> {}

impl FusedIterator for MapItems<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(entries: &[u8]) -> Vec<u8> {
        let mut d = vec![0_u8; 8];
        d.extend_from_slice(entries);
        d
    }

    #[test]
    fn views_read_their_fields() {
        let d: Vec<u8> = (1..=12).collect();
        let h = EntryHeader::parse(&d, 0).unwrap();
        assert_eq!(
            (h.size(), h.flags(), h.key()),
            (0x0201, 0x0403, 0x0807_0605)
        );
        let m = MapItem::parse(&d, 0).unwrap();
        assert_eq!(m.name(), ResId(0x0403_0201));
        assert_eq!(
            (m.value().size(), m.value().data(), m.value().offset()),
            (0x0605, 0x0c0b_0a09, 4)
        );
    }

    #[test]
    fn simple_compact_and_map_entries() {
        // A simple entry: size 8, key 3, then a Res_value int 7.
        let mut e = Vec::new();
        e.extend_from_slice(&[8, 0, 2, 0, 3, 0, 0, 0]);
        e.extend_from_slice(&[8, 0, 0, 0x10, 7, 0, 0, 0]);
        // A compact entry at 16: key 5, flags compact with type 0x12, data 1.
        e.extend_from_slice(&[5, 0, 0x08, 0x12, 1, 0, 0, 0]);
        // A map entry at 24: size 16, flags complex, key 9, parent, count 1.
        e.extend_from_slice(&[16, 0, 1, 0, 9, 0, 0, 0]);
        e.extend_from_slice(&0x7f01_0000_u32.to_le_bytes());
        e.extend_from_slice(&1_u32.to_le_bytes());
        e.extend_from_slice(&ATTR_TYPE.to_le_bytes());
        e.extend_from_slice(&[8, 0, 0, 0x11, 0xff, 0, 0, 0]);
        let d = chunk(&e);
        let n = d.len();
        let simple = Entry::parse(&d, 0, n, 8, 0, 0).unwrap();
        assert!(simple.is_public() && !simple.is_map() && !simple.is_compact());
        assert_eq!(simple.key(), 3);
        assert_eq!(simple.value().unwrap().value(), Value::Int(7));
        assert!(simple.map().is_none());
        let compact = Entry::parse(&d, 0, n, 8, 16, 1).unwrap();
        assert!(compact.is_compact());
        assert_eq!((compact.key(), compact.size(), compact.index()), (5, 8, 1));
        assert_eq!(compact.value().unwrap().value(), Value::Bool(true));
        let map = Entry::parse(&d, 0, n, 8, 24, 2).unwrap();
        let m = map.map().unwrap();
        assert_eq!((m.parent(), m.len()), (Some(ResId(0x7f01_0000)), 1));
        let item = m.item(ResId(ATTR_TYPE)).unwrap();
        assert_eq!(item.value().value(), Value::Hex(0xff));
        assert!(map.value().is_none());
    }

    #[test]
    fn verify_res_table_entry() {
        let mut e = vec![8, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0x10, 0, 0, 0, 0];
        let d = chunk(&e);
        let n = d.len();
        assert_eq!(Entry::check(&d, 0, n, 8, 1), Err(EntryFault::Unaligned));
        assert_eq!(Entry::check(&d, 0, n, 8, 12), Err(EntryFault::PastChunk));
        assert_eq!(
            Entry::check(&d, 0, n, u32::MAX - 3, 8),
            Err(EntryFault::PastChunk)
        );
        assert_eq!(Entry::check(&d, 0, n, 8, 0), Ok(8));
        // Size below 8.
        e[0] = 4;
        let d = chunk(&e);
        assert_eq!(Entry::check(&d, 0, n, 8, 0), Err(EntryFault::TooSmall));
        // The value's size below 8.
        e[0] = 8;
        e[8] = 4;
        let d = chunk(&e);
        assert_eq!(Entry::check(&d, 0, n, 8, 0), Err(EntryFault::ValueTooSmall));
        // A value that runs past the chunk.
        assert_eq!(
            Entry::check(&d, 0, n - 4, 8, 0),
            Err(EntryFault::ValuePastChunk)
        );
        // A map whose count runs past the chunk.
        let mut m = vec![16, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0];
        m.extend_from_slice(&[0; 12]);
        let d = chunk(&m);
        assert_eq!(
            Entry::check(&d, 0, d.len(), 8, 0),
            Err(EntryFault::MapPastChunk)
        );
        m[0] = 18;
        let d = chunk(&m);
        assert_eq!(
            Entry::check(&d, 0, d.len(), 8, 0),
            Err(EntryFault::MapUnaligned)
        );
        assert!(matches!(
            Entry::parse(&d, 0, d.len(), 8, 0, 0),
            Err(Error::Malformed { offset: 8, .. })
        ));
    }
}
