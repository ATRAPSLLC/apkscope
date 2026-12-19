//! The DEX `map_list`: every section of the file, by type, offset and count.
//!
//! Source: `art/libdexfile/dex/dex_file.h` (`MapItemType`),
//! `dex_file_structs.h` (`MapItem`, `MapList`), `dex_file_verifier.cc`
//! (`CheckMap`, `IsDataSectionType`, the alignment per type).

use crate::{
    error::Result,
    reader::{bytes_at, u32_at},
    table::Table,
};

/// The type of a section, as the map names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ItemType {
    /// `header_item` (0x0000).
    Header,
    /// `string_id_item` (0x0001).
    StringId,
    /// `type_id_item` (0x0002).
    TypeId,
    /// `proto_id_item` (0x0003).
    ProtoId,
    /// `field_id_item` (0x0004).
    FieldId,
    /// `method_id_item` (0x0005).
    MethodId,
    /// `class_def_item` (0x0006).
    ClassDef,
    /// `call_site_id_item` (0x0007).
    CallSiteId,
    /// `method_handle_item` (0x0008).
    MethodHandle,
    /// `map_list` (0x1000).
    MapList,
    /// `type_list` (0x1001).
    TypeList,
    /// `annotation_set_ref_list` (0x1002).
    AnnotationSetRefList,
    /// `annotation_set_item` (0x1003).
    AnnotationSet,
    /// `class_data_item` (0x2000).
    ClassData,
    /// `code_item` (0x2001).
    Code,
    /// `string_data_item` (0x2002).
    StringData,
    /// `debug_info_item` (0x2003).
    DebugInfo,
    /// `annotation_item` (0x2004).
    Annotation,
    /// `encoded_array_item` (0x2005).
    EncodedArray,
    /// `annotations_directory_item` (0x2006).
    AnnotationsDirectory,
    /// `hiddenapi_class_data_item` (0xf000).
    HiddenapiClassData,
    /// A type code ART does not define.
    Unknown(u16),
}

impl ItemType {
    /// Every defined type, in order of code.
    pub const ALL: [ItemType; 21] = [
        ItemType::Header,
        ItemType::StringId,
        ItemType::TypeId,
        ItemType::ProtoId,
        ItemType::FieldId,
        ItemType::MethodId,
        ItemType::ClassDef,
        ItemType::CallSiteId,
        ItemType::MethodHandle,
        ItemType::MapList,
        ItemType::TypeList,
        ItemType::AnnotationSetRefList,
        ItemType::AnnotationSet,
        ItemType::ClassData,
        ItemType::Code,
        ItemType::StringData,
        ItemType::DebugInfo,
        ItemType::Annotation,
        ItemType::EncodedArray,
        ItemType::AnnotationsDirectory,
        ItemType::HiddenapiClassData,
    ];

    /// Returns the type of a code.
    pub fn from_code(code: u16) -> Self {
        match code {
            0x0000 => ItemType::Header,
            0x0001 => ItemType::StringId,
            0x0002 => ItemType::TypeId,
            0x0003 => ItemType::ProtoId,
            0x0004 => ItemType::FieldId,
            0x0005 => ItemType::MethodId,
            0x0006 => ItemType::ClassDef,
            0x0007 => ItemType::CallSiteId,
            0x0008 => ItemType::MethodHandle,
            0x1000 => ItemType::MapList,
            0x1001 => ItemType::TypeList,
            0x1002 => ItemType::AnnotationSetRefList,
            0x1003 => ItemType::AnnotationSet,
            0x2000 => ItemType::ClassData,
            0x2001 => ItemType::Code,
            0x2002 => ItemType::StringData,
            0x2003 => ItemType::DebugInfo,
            0x2004 => ItemType::Annotation,
            0x2005 => ItemType::EncodedArray,
            0x2006 => ItemType::AnnotationsDirectory,
            0xf000 => ItemType::HiddenapiClassData,
            other => ItemType::Unknown(other),
        }
    }

    /// Returns the type's bit among the known types, zero for an unknown
    /// one: header 0 to hidden API class data 20, in declaration order.
    ///
    /// Source: `art/libdexfile/dex/dex_file_verifier.cc`,
    /// `MapTypeToBitMask`.
    pub fn bit_mask(self) -> u32 {
        let bit = match self {
            ItemType::Header => 0,
            ItemType::StringId => 1,
            ItemType::TypeId => 2,
            ItemType::ProtoId => 3,
            ItemType::FieldId => 4,
            ItemType::MethodId => 5,
            ItemType::ClassDef => 6,
            ItemType::CallSiteId => 7,
            ItemType::MethodHandle => 8,
            ItemType::MapList => 9,
            ItemType::TypeList => 10,
            ItemType::AnnotationSetRefList => 11,
            ItemType::AnnotationSet => 12,
            ItemType::ClassData => 13,
            ItemType::Code => 14,
            ItemType::StringData => 15,
            ItemType::DebugInfo => 16,
            ItemType::Annotation => 17,
            ItemType::EncodedArray => 18,
            ItemType::AnnotationsDirectory => 19,
            ItemType::HiddenapiClassData => 20,
            ItemType::Unknown(_) => return 0,
        };
        1 << bit
    }

    /// Returns the type's code.
    pub fn code(self) -> u16 {
        match self {
            ItemType::Header => 0x0000,
            ItemType::StringId => 0x0001,
            ItemType::TypeId => 0x0002,
            ItemType::ProtoId => 0x0003,
            ItemType::FieldId => 0x0004,
            ItemType::MethodId => 0x0005,
            ItemType::ClassDef => 0x0006,
            ItemType::CallSiteId => 0x0007,
            ItemType::MethodHandle => 0x0008,
            ItemType::MapList => 0x1000,
            ItemType::TypeList => 0x1001,
            ItemType::AnnotationSetRefList => 0x1002,
            ItemType::AnnotationSet => 0x1003,
            ItemType::ClassData => 0x2000,
            ItemType::Code => 0x2001,
            ItemType::StringData => 0x2002,
            ItemType::DebugInfo => 0x2003,
            ItemType::Annotation => 0x2004,
            ItemType::EncodedArray => 0x2005,
            ItemType::AnnotationsDirectory => 0x2006,
            ItemType::HiddenapiClassData => 0xf000,
            ItemType::Unknown(code) => code,
        }
    }

    /// Returns whether the type lives in the data section
    /// (`IsDataSectionType`): everything but the header and the id sections.
    pub fn is_data(self) -> bool {
        !matches!(
            self,
            ItemType::Header
                | ItemType::StringId
                | ItemType::TypeId
                | ItemType::ProtoId
                | ItemType::FieldId
                | ItemType::MethodId
                | ItemType::ClassDef
        )
    }

    /// Returns the alignment ART requires of a section of this type
    /// (`CheckMap`): one byte for the byte streams, four for the rest.
    pub fn alignment(self) -> usize {
        match self {
            ItemType::ClassData
            | ItemType::StringData
            | ItemType::DebugInfo
            | ItemType::Annotation
            | ItemType::EncodedArray => 1,
            _ => 4,
        }
    }

    /// Returns the size of one item for the types of constant size.
    pub fn item_size(self) -> Option<usize> {
        match self {
            ItemType::Header => Some(0x70),
            ItemType::StringId | ItemType::TypeId | ItemType::CallSiteId => Some(4),
            ItemType::ProtoId => Some(12),
            ItemType::FieldId | ItemType::MethodId | ItemType::MethodHandle => Some(8),
            ItemType::ClassDef => Some(32),
            _ => None,
        }
    }
}

fixed_view! {
    /// A `map_item`: one section. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 2 | `type` |
    /// | 2 | 2 | unused |
    /// | 4 | 4 | `size` (item count) |
    /// | 8 | 4 | `offset` |
    ///
    /// Source: `dex_file_structs.h`, `MapItem`.
    pub struct MapItem, 12, "dex map_item";
}

impl MapItem<'_> {
    /// Returns the section type.
    pub fn item_type(&self) -> ItemType {
        ItemType::from_code(self.field_u16(0))
    }

    /// Returns the unused field, zero in a conforming file.
    pub fn unused(&self) -> u16 {
        self.field_u16(2)
    }

    /// Returns the number of items in the section.
    pub fn size(&self) -> u32 {
        self.field_u32(4)
    }

    /// Returns the offset of the section.
    pub fn item_offset(&self) -> u32 {
        self.field_u32(8)
    }
}

/// A section the map list places, walked item by item to where it ends: what
/// [`Dex::sections`](crate::dex::Dex::sections) returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Section {
    /// The section's type.
    pub kind: ItemType,
    /// Where the section starts, as the map item states it.
    pub start: usize,
    /// How many items the map item states.
    pub count: u32,
    /// Where the section's last item ends; `None` when an item does not
    /// read, so the walk cannot tell.
    pub end: Option<usize>,
    /// Where the map item stating the section lies in the file.
    pub entry: usize,
}

/// Where two sections the map list places one after the other meet out of
/// order: what [`Dex::seams`](crate::dex::Dex::seams) returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seam {
    /// Whether the later section starts inside the earlier one, or past
    /// where its alignment puts it.
    pub kind: SeamKind,
    /// Where the earlier section ends.
    pub from: usize,
    /// Where the later section starts.
    pub to: usize,
    /// Where the map item stating the later section lies in the file.
    pub entry: usize,
}

/// How two sections meet out of order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeamKind {
    /// The later section starts before the earlier one ends.
    Overlap,
    /// Bytes no section holds lie between them, past the alignment padding.
    Gap,
}

impl Seam {
    /// Returns the bytes between the two ends: those both sections claim for
    /// an overlap, those neither holds (the padding included) for a gap.
    pub fn len(&self) -> usize {
        self.from.abs_diff(self.to)
    }

    /// Returns whether the seam spans no byte (never, for a seam
    /// [`Dex::seams`](crate::dex::Dex::seams) returns).
    pub fn is_empty(&self) -> bool {
        self.from == self.to
    }
}

/// The `map_list`: a count and that many [`MapItem`]s. Table.
///
/// | Offset | Size | Field |
/// |---|---|---|
/// | 0 | 4 | `size` |
/// | 4 | 12 x `size` | `list` |
///
/// Source: `dex_file_structs.h`, `MapList`.
#[derive(Debug, Clone, Copy)]
pub struct MapList<'a> {
    /// Offset of the list in the data.
    offset: usize,
    /// The items.
    items: Table<'a, MapItem<'a>>,
}

impl<'a> MapList<'a> {
    /// Returns the map list at `offset` of `data`; its count is clamped to
    /// the items that fit.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`](crate::error::Error::Truncated) if the count
    /// itself does not fit.
    pub fn parse(data: &'a [u8], offset: usize) -> Result<Self> {
        let count =
            bytes_at(data, offset, 4, "dex map_list.size").map(|b| u32_at(b, 0).unwrap_or(0))?;
        let items = Table::new(data, offset.saturating_add(4), count);
        Ok(MapList { offset, items })
    }

    /// Returns the offset of the list.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the items.
    pub fn items(&self) -> Table<'a, MapItem<'a>> {
        self.items
    }

    /// Returns the first item of `kind`.
    pub fn find(&self, kind: ItemType) -> Option<MapItem<'a>> {
        self.items.iter().find(|i| i.item_type() == kind)
    }

    /// Returns the size of the list in bytes, from its declared count.
    pub fn byte_len(&self) -> usize {
        self.items.byte_len().saturating_add(4)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn item_type_codes_round_trip() {
        for t in ItemType::ALL {
            assert_eq!(ItemType::from_code(t.code()), t);
        }
        assert_eq!(ItemType::from_code(0x1234), ItemType::Unknown(0x1234));
        assert_eq!(ItemType::Unknown(0x1234).code(), 0x1234);
        assert!(!ItemType::ClassDef.is_data());
        assert!(ItemType::CallSiteId.is_data());
        assert_eq!(ItemType::StringData.alignment(), 1);
        assert_eq!(ItemType::Code.alignment(), 4);
        assert_eq!(ItemType::ClassDef.item_size(), Some(32));
        assert_eq!(ItemType::Code.item_size(), None);
    }

    #[test]
    fn map_list_reads_items() {
        let mut d = vec![0xee; 4];
        d.extend_from_slice(&2_u32.to_le_bytes());
        for (t, n, o) in [(0x0000_u16, 1_u32, 0_u32), (0x1000, 1, 4)] {
            d.extend_from_slice(&t.to_le_bytes());
            d.extend_from_slice(&7_u16.to_le_bytes());
            d.extend_from_slice(&n.to_le_bytes());
            d.extend_from_slice(&o.to_le_bytes());
        }
        let m = MapList::parse(&d, 4).unwrap();
        assert_eq!(m.offset(), 4);
        assert_eq!(m.items().len(), 2);
        assert_eq!(m.byte_len(), 28);
        let first = m.items().get(0).unwrap();
        assert_eq!(
            (
                first.item_type(),
                first.unused(),
                first.size(),
                first.item_offset()
            ),
            (ItemType::Header, 7, 1, 0)
        );
        assert_eq!(m.find(ItemType::MapList).unwrap().item_offset(), 4);
        assert!(m.find(ItemType::Code).is_none());
        // A count beyond the data is clamped.
        let m = MapList::parse(&d[..20], 4).unwrap();
        assert_eq!(m.items().len(), 1);
        assert_eq!(m.items().declared_len(), 2);
        assert!(MapList::parse(&d, 30).is_err());
    }
}
