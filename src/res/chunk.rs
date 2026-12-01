//! Chunk headers (`ResChunk_header`) and Android's check of one chunk.

/// Chunk type of a string pool (`RES_STRING_POOL_TYPE`).
pub const STRING_POOL: u16 = 0x0001;
/// Chunk type of a resource table (`RES_TABLE_TYPE`).
pub const TABLE: u16 = 0x0002;
/// Chunk type of a binary XML document (`RES_XML_TYPE`).
pub const XML: u16 = 0x0003;
/// First chunk type of an XML node (`RES_XML_FIRST_CHUNK_TYPE`).
pub const XML_FIRST_NODE: u16 = 0x0100;
/// Chunk type of a namespace start (`RES_XML_START_NAMESPACE_TYPE`).
pub const XML_START_NAMESPACE: u16 = 0x0100;
/// Chunk type of a namespace end (`RES_XML_END_NAMESPACE_TYPE`).
pub const XML_END_NAMESPACE: u16 = 0x0101;
/// Chunk type of an element start (`RES_XML_START_ELEMENT_TYPE`).
pub const XML_START_ELEMENT: u16 = 0x0102;
/// Chunk type of an element end (`RES_XML_END_ELEMENT_TYPE`).
pub const XML_END_ELEMENT: u16 = 0x0103;
/// Chunk type of character data (`RES_XML_CDATA_TYPE`).
pub const XML_CDATA: u16 = 0x0104;
/// Last chunk type of an XML node (`RES_XML_LAST_CHUNK_TYPE`).
pub const XML_LAST_NODE: u16 = 0x017f;
/// Chunk type of the attribute resource map (`RES_XML_RESOURCE_MAP_TYPE`).
pub const XML_RESOURCE_MAP: u16 = 0x0180;
/// Chunk type of a resource package (`RES_TABLE_PACKAGE_TYPE`).
pub const TABLE_PACKAGE: u16 = 0x0200;
/// Chunk type of a resource type (`RES_TABLE_TYPE_TYPE`).
pub const TABLE_TYPE: u16 = 0x0201;
/// Chunk type of a resource type specification (`RES_TABLE_TYPE_SPEC_TYPE`).
pub const TABLE_TYPE_SPEC: u16 = 0x0202;
/// Chunk type of a shared library table (`RES_TABLE_LIBRARY_TYPE`).
pub const TABLE_LIBRARY: u16 = 0x0203;
/// Chunk type of an overlayable declaration (`RES_TABLE_OVERLAYABLE_TYPE`).
pub const TABLE_OVERLAYABLE: u16 = 0x0204;
/// Chunk type of an overlayable policy (`RES_TABLE_OVERLAYABLE_POLICY_TYPE`).
pub const TABLE_OVERLAYABLE_POLICY: u16 = 0x0205;
/// Chunk type of staged aliases (`RES_TABLE_STAGED_ALIAS_TYPE`).
pub const TABLE_STAGED_ALIAS: u16 = 0x0206;
/// Chunk type of flagged entries (`RES_TABLE_FLAGGED`).
pub const TABLE_FLAGGED: u16 = 0x0207;
/// Chunk type of a flag list (`RES_TABLE_FLAG_LIST`).
pub const TABLE_FLAG_LIST: u16 = 0x0208;

fixed_view! {
    /// The header every chunk starts with. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 2 | `type` |
    /// | 2 | 2 | `headerSize`: bytes of this chunk's header |
    /// | 4 | 4 | `size`: bytes of the chunk, header included |
    ///
    /// Source: `ResourceTypes.h`, `ResChunk_header`.
    pub struct ChunkHeader, 8, "res chunk header";
}

impl ChunkHeader<'_> {
    /// Returns the chunk type.
    pub fn chunk_type(&self) -> u16 {
        self.field_u16(0)
    }

    /// Returns the declared header size.
    pub fn header_size(&self) -> u16 {
        self.field_u16(2)
    }

    /// Returns the declared chunk size.
    pub fn size(&self) -> u32 {
        self.field_u32(4)
    }

    /// Returns what Android's `validate_chunk` finds wrong with this chunk,
    /// read with a header of at least `min_header` bytes and ending no later
    /// than `end` (an offset in the same data as [`Self::offset`]); `None`
    /// when it passes.
    ///
    /// The checks run in Android's order and the first failing one is
    /// returned.
    pub fn check(&self, min_header: usize, end: usize) -> Option<ChunkFault> {
        let header = usize::from(self.header_size());
        let size = self.size();
        if header < min_header {
            return Some(ChunkFault::HeaderTooSmall);
        }
        if u64::from(self.header_size()) > u64::from(size) {
            return Some(ChunkFault::SizeBelowHeader);
        }
        if (u32::from(self.header_size()) | size) & 3 != 0 {
            return Some(ChunkFault::Unaligned);
        }
        let room = end.saturating_sub(self.offset());
        if usize::try_from(size).map_or(true, |s| s > room) {
            return Some(ChunkFault::PastEnd);
        }
        None
    }
}

/// What Android's `validate_chunk` refuses in a chunk header.
///
/// Source: `ResourceTypes.cpp`, `validate_chunk`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ChunkFault {
    /// The header size is below the structure's size.
    HeaderTooSmall,
    /// The chunk size is below the header size.
    SizeBelowHeader,
    /// The header size or the chunk size is not a multiple of 4.
    Unaligned,
    /// The chunk runs past the end of its container.
    PastEnd,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(t: u16, h: u16, s: u32) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&t.to_le_bytes());
        d.extend_from_slice(&h.to_le_bytes());
        d.extend_from_slice(&s.to_le_bytes());
        d
    }

    #[test]
    fn fields_read_at_their_offsets() {
        let d = header(0x0102, 0x0010, 0x0000_0024);
        let c = ChunkHeader::parse(&d, 0).unwrap();
        assert_eq!(c.chunk_type(), 0x0102);
        assert_eq!(c.header_size(), 0x10);
        assert_eq!(c.size(), 0x24);
        assert!(ChunkHeader::parse(&d[..7], 0).is_err());
    }

    #[test]
    fn check_follows_validate_chunk_order() {
        let ok = header(1, 16, 32);
        let c = ChunkHeader::parse(&ok, 0).unwrap();
        assert_eq!(c.check(16, 32), None);
        assert_eq!(c.check(20, 32), Some(ChunkFault::HeaderTooSmall));
        assert_eq!(c.check(16, 31), Some(ChunkFault::PastEnd));
        let small = header(1, 16, 8);
        assert_eq!(
            ChunkHeader::parse(&small, 0).unwrap().check(8, 64),
            Some(ChunkFault::SizeBelowHeader)
        );
        let odd = header(1, 16, 34);
        assert_eq!(
            ChunkHeader::parse(&odd, 0).unwrap().check(8, 64),
            Some(ChunkFault::Unaligned)
        );
        // The end is an offset in the same data: a chunk at 4 with size 32
        // needs the end at 36.
        let mut at4 = vec![0; 4];
        at4.extend_from_slice(&header(1, 8, 32));
        let c = ChunkHeader::parse(&at4, 4).unwrap();
        assert_eq!(c.check(8, 36), None);
        assert_eq!(c.check(8, 35), Some(ChunkFault::PastEnd));
    }
}
