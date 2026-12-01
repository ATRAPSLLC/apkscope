//! The DEX index spaces and the id items.
//!
//! DEX has eight index spaces that all look like integers; mixing them is the
//! classic defect of a DEX reader, so each has its own newtype.
//! The id items are fixed views read from the id sections of the header.
//!
//! Source: `art/libdexfile/dex/dex_file_structs.h` (`StringId`, `TypeId`,
//! `ProtoId`, `FieldId`, `MethodId`, `ClassDef`, `TypeItem`) and
//! `dex_file.h` (`kDexNoIndex16`, `kDexNoIndex32`).

use core::fmt;

use crate::{
    error::Result,
    reader::{bytes_at, u32_at},
    table::Table,
};

/// The "no index" value of a 16-bit index field (`kDexNoIndex16`).
pub const NO_INDEX_16: u16 = 0xffff;

/// The "no index" value of a 32-bit index field (`kDexNoIndex32`).
pub const NO_INDEX_32: u32 = 0xffff_ffff;

/// Declares one index newtype.
macro_rules! index {
    ($(#[$doc:meta])* $name:ident, $label:literal) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(transparent)]
        pub struct $name(pub u32);

        impl $name {
            /// Returns the index as a `u32`.
            pub const fn get(self) -> u32 {
                self.0
            }

            /// Returns the index as a `usize`, for table access.
            pub fn as_usize(self) -> usize {
                usize::try_from(self.0).unwrap_or(usize::MAX)
            }
        }

        impl From<u32> for $name {
            fn from(value: u32) -> Self {
                $name(value)
            }
        }

        impl From<u16> for $name {
            fn from(value: u16) -> Self {
                $name(u32::from(value))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!($label, "#{}"), self.0)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0)
            }
        }
    };
}

index!(
    /// An index into `string_ids`.
    StringIdx,
    "string"
);
index!(
    /// An index into `type_ids`.
    TypeIdx,
    "type"
);
index!(
    /// An index into `proto_ids`.
    ProtoIdx,
    "proto"
);
index!(
    /// An index into `field_ids`.
    FieldIdx,
    "field"
);
index!(
    /// An index into `method_ids`.
    MethodIdx,
    "method"
);
index!(
    /// An index into `class_defs`.
    ClassIdx,
    "class"
);
index!(
    /// An index into `call_site_ids`.
    CallSiteIdx,
    "call_site"
);
index!(
    /// An index into `method_handles`.
    MethodHandleIdx,
    "method_handle"
);

/// Returns `None` for the 16-bit "no index" value, else the index.
fn opt16<T: From<u16>>(raw: u16) -> Option<T> {
    (raw != NO_INDEX_16).then(|| T::from(raw))
}

/// Returns `None` for the 32-bit "no index" value, else the index.
fn opt32<T: From<u32>>(raw: u32) -> Option<T> {
    (raw != NO_INDEX_32).then(|| T::from(raw))
}

fixed_view! {
    /// A `string_id_item`: where a string's data starts. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 4 | `string_data_off` |
    ///
    /// Source: `dex_file_structs.h`, `StringId`.
    pub struct StringId, 4, "dex string_id_item";
}

impl StringId<'_> {
    /// Returns the offset of the string's `string_data_item`.
    pub fn string_data_off(&self) -> u32 {
        self.field_u32(0)
    }
}

fixed_view! {
    /// A `type_id_item`: the descriptor string of a type. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 4 | `descriptor_idx` |
    ///
    /// Source: `dex_file_structs.h`, `TypeId`.
    pub struct TypeId, 4, "dex type_id_item";
}

impl TypeId<'_> {
    /// Returns the index of the type's descriptor string.
    pub fn descriptor_idx(&self) -> StringIdx {
        StringIdx(self.field_u32(0))
    }
}

fixed_view! {
    /// A `proto_id_item`: a method prototype. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 4 | `shorty_idx` |
    /// | 4 | 2 | `return_type_idx` |
    /// | 6 | 2 | padding |
    /// | 8 | 4 | `parameters_off` |
    ///
    /// Source: `dex_file_structs.h`, `ProtoId`.
    pub struct ProtoId, 12, "dex proto_id_item";
}

impl ProtoId<'_> {
    /// Returns the index of the shorty descriptor string.
    pub fn shorty_idx(&self) -> StringIdx {
        StringIdx(self.field_u32(0))
    }

    /// Returns the type index of the return type.
    pub fn return_type_idx(&self) -> TypeIdx {
        TypeIdx::from(self.field_u16(4))
    }

    /// Returns the padding field, zero in a conforming file.
    pub fn padding(&self) -> u16 {
        self.field_u16(6)
    }

    /// Returns the offset of the parameter `type_list`, zero for none.
    pub fn parameters_off(&self) -> u32 {
        self.field_u32(8)
    }
}

fixed_view! {
    /// A `field_id_item`: a field reference. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 2 | `class_idx` |
    /// | 2 | 2 | `type_idx` |
    /// | 4 | 4 | `name_idx` |
    ///
    /// Source: `dex_file_structs.h`, `FieldId`.
    pub struct FieldId, 8, "dex field_id_item";
}

impl FieldId<'_> {
    /// Returns the type index of the defining class.
    pub fn class_idx(&self) -> TypeIdx {
        TypeIdx::from(self.field_u16(0))
    }

    /// Returns the type index of the field's type.
    pub fn type_idx(&self) -> TypeIdx {
        TypeIdx::from(self.field_u16(2))
    }

    /// Returns the index of the field's name string.
    pub fn name_idx(&self) -> StringIdx {
        StringIdx(self.field_u32(4))
    }
}

fixed_view! {
    /// A `method_id_item`: a method reference. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 2 | `class_idx` |
    /// | 2 | 2 | `proto_idx` |
    /// | 4 | 4 | `name_idx` |
    ///
    /// Source: `dex_file_structs.h`, `MethodId`.
    pub struct MethodId, 8, "dex method_id_item";
}

impl MethodId<'_> {
    /// Returns the type index of the defining class.
    pub fn class_idx(&self) -> TypeIdx {
        TypeIdx::from(self.field_u16(0))
    }

    /// Returns the index of the method's prototype.
    pub fn proto_idx(&self) -> ProtoIdx {
        ProtoIdx::from(self.field_u16(2))
    }

    /// Returns the index of the method's name string.
    pub fn name_idx(&self) -> StringIdx {
        StringIdx(self.field_u32(4))
    }
}

fixed_view! {
    /// A `class_def_item`: one class defined by the file. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 2 | `class_idx` |
    /// | 2 | 2 | padding |
    /// | 4 | 4 | `access_flags` |
    /// | 8 | 2 | `superclass_idx` (`0xffff`: none) |
    /// | 10 | 2 | padding |
    /// | 12 | 4 | `interfaces_off` |
    /// | 16 | 4 | `source_file_idx` (`0xffffffff`: none) |
    /// | 20 | 4 | `annotations_off` |
    /// | 24 | 4 | `class_data_off` |
    /// | 28 | 4 | `static_values_off` |
    ///
    /// Source: `dex_file_structs.h`, `ClassDef`.
    pub struct ClassDef, 32, "dex class_def_item";
}

impl ClassDef<'_> {
    /// Returns the type index of the class.
    pub fn class_idx(&self) -> TypeIdx {
        TypeIdx::from(self.field_u16(0))
    }

    /// Returns the first padding field, zero in a conforming file.
    pub fn padding1(&self) -> u16 {
        self.field_u16(2)
    }

    /// Returns the access flags as stored.
    pub fn access_flags(&self) -> u32 {
        self.field_u32(4)
    }

    /// Returns the superclass, or `None` for `0xffff` (only `java.lang.Object`).
    pub fn superclass_idx(&self) -> Option<TypeIdx> {
        opt16(self.field_u16(8))
    }

    /// Returns the second padding field, zero in a conforming file.
    pub fn padding2(&self) -> u16 {
        self.field_u16(10)
    }

    /// Returns the offset of the interfaces `type_list`, zero for none.
    pub fn interfaces_off(&self) -> u32 {
        self.field_u32(12)
    }

    /// Returns the source file name, or `None` for `NO_INDEX`.
    pub fn source_file_idx(&self) -> Option<StringIdx> {
        opt32(self.field_u32(16))
    }

    /// Returns the offset of the `annotations_directory_item`, zero for none.
    pub fn annotations_off(&self) -> u32 {
        self.field_u32(20)
    }

    /// Returns the offset of the `class_data_item`, zero for none.
    pub fn class_data_off(&self) -> u32 {
        self.field_u32(24)
    }

    /// Returns the offset of the static values `encoded_array_item`, zero for none.
    pub fn static_values_off(&self) -> u32 {
        self.field_u32(28)
    }
}

fixed_view! {
    /// A `type_item` of a `type_list`. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 2 | `type_idx` |
    ///
    /// Source: `dex_file_structs.h`, `TypeItem`.
    pub struct TypeItem, 2, "dex type_item";
}

impl TypeItem<'_> {
    /// Returns the type index.
    pub fn type_idx(&self) -> TypeIdx {
        TypeIdx::from(self.field_u16(0))
    }
}

/// A `type_list`: a count and that many [`TypeItem`]s. Table.
///
/// | Offset | Size | Field |
/// |---|---|---|
/// | 0 | 4 | `size` |
/// | 4 | 2 x `size` | `list` |
///
/// Source: `dex_file_structs.h`, `TypeList`.
#[derive(Debug, Clone, Copy)]
pub struct TypeList<'a> {
    /// Offset of the list, zero for the empty list of a zero offset.
    offset: usize,
    /// The items.
    items: Table<'a, TypeItem<'a>>,
}

impl<'a> TypeList<'a> {
    /// Returns the list at `offset` of `data`; offset zero is the empty list.
    /// The count is clamped to the items that fit.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`](crate::error::Error::Truncated) if the count does
    /// not fit.
    pub fn parse(data: &'a [u8], offset: u32) -> Result<Self> {
        if offset == 0 {
            return Ok(TypeList {
                offset: 0,
                items: Table::empty(),
            });
        }
        let at = usize::try_from(offset).unwrap_or(usize::MAX);
        let count =
            bytes_at(data, at, 4, "dex type_list.size").map(|b| u32_at(b, 0).unwrap_or(0))?;
        Ok(TypeList {
            offset: at,
            items: Table::new(data, at.saturating_add(4), count),
        })
    }

    /// Returns the offset of the list (zero for none).
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the items.
    pub fn items(&self) -> Table<'a, TypeItem<'a>> {
        self.items
    }

    /// Returns the number of items that can be read.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Returns whether the list is empty.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Returns the type at `index`.
    pub fn get(&self, index: usize) -> Option<TypeIdx> {
        self.items.get(index).map(|t| t.type_idx())
    }

    /// Returns an iterator over the types.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = TypeIdx> + DoubleEndedIterator + 'a {
        self.items.iter().map(|t| t.type_idx())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_types_format_and_convert() {
        let t = TypeIdx::from(7_u16);
        assert_eq!(t.get(), 7);
        assert_eq!(t.as_usize(), 7);
        assert_eq!(format!("{t:?}"), "type#7");
        assert_eq!(format!("{}", StringIdx(3)), "3");
        assert_eq!(opt16::<TypeIdx>(0xffff), None);
        assert_eq!(opt16::<TypeIdx>(2), Some(TypeIdx(2)));
        assert_eq!(opt32::<StringIdx>(u32::MAX), None);
        assert_eq!(opt32::<StringIdx>(0), Some(StringIdx(0)));
    }

    #[test]
    fn id_items_read_their_fields() {
        let proto = [1, 0, 0, 0, 2, 0, 3, 0, 4, 0, 0, 0];
        let p = ProtoId::parse(&proto, 0).unwrap();
        assert_eq!(
            (
                p.shorty_idx(),
                p.return_type_idx(),
                p.padding(),
                p.parameters_off()
            ),
            (StringIdx(1), TypeIdx(2), 3, 4)
        );
        assert!(ProtoId::parse(&proto[..11], 0).is_err());

        let field = [1, 0, 2, 0, 3, 0, 0, 0];
        let f = FieldId::parse(&field, 0).unwrap();
        assert_eq!(
            (f.class_idx(), f.type_idx(), f.name_idx()),
            (TypeIdx(1), TypeIdx(2), StringIdx(3))
        );
        let m = MethodId::parse(&field, 0).unwrap();
        assert_eq!(
            (m.class_idx(), m.proto_idx(), m.name_idx()),
            (TypeIdx(1), ProtoIdx(2), StringIdx(3))
        );
        assert!(MethodId::parse(&field, 1).is_err());

        let s = StringId::parse(&[9, 0, 0, 0], 0).unwrap();
        assert_eq!(s.string_data_off(), 9);
        let t = TypeId::parse(&[5, 0, 0, 0], 0).unwrap();
        assert_eq!(t.descriptor_idx(), StringIdx(5));
        let ti = TypeItem::parse(&[0, 8, 0], 1).unwrap();
        assert_eq!(
            (ti.type_idx(), ti.offset(), ti.bytes()),
            (TypeIdx(8), 1, &[8, 0][..])
        );
    }

    #[test]
    fn class_def_reads_every_field() {
        let mut d = Vec::new();
        for (v, w) in [
            (1_u32, 2),
            (2, 2),
            (3, 4),
            (0xffff, 2),
            (5, 2),
            (6, 4),
            (u32::MAX, 4),
            (8, 4),
            (9, 4),
            (10, 4),
        ] {
            d.extend_from_slice(&v.to_le_bytes()[..w]);
        }
        let c = ClassDef::parse(&d, 0).unwrap();
        assert_eq!(c.class_idx(), TypeIdx(1));
        assert_eq!(c.padding1(), 2);
        assert_eq!(c.access_flags(), 3);
        assert_eq!(c.superclass_idx(), None);
        assert_eq!(c.padding2(), 5);
        assert_eq!(c.interfaces_off(), 6);
        assert_eq!(c.source_file_idx(), None);
        assert_eq!(c.annotations_off(), 8);
        assert_eq!(c.class_data_off(), 9);
        assert_eq!(c.static_values_off(), 10);
        assert!(ClassDef::parse(&d[..31], 0).is_err());
    }

    #[test]
    fn type_list_reads_count_and_items() {
        let d = [0, 0, 2, 0, 0, 0, 5, 0, 6, 0];
        let l = TypeList::parse(&d, 2).unwrap();
        assert_eq!(l.offset(), 2);
        assert_eq!(l.iter().collect::<Vec<_>>(), [TypeIdx(5), TypeIdx(6)]);
        assert_eq!(l.get(1), Some(TypeIdx(6)));
        assert_eq!(l.len(), 2);
        let empty = TypeList::parse(&d, 0).unwrap();
        assert!(empty.is_empty());
        assert_eq!(l.items().declared_len(), 2);
        let clamped = TypeList::parse(&d[..8], 2).unwrap();
        assert_eq!(clamped.len(), 1);
        assert!(TypeList::parse(&d, 8).is_err());
    }

    #[test]
    fn id_tables_index_by_position() {
        let d = [0, 0, 1, 0, 0, 0, 2, 0, 0, 0];
        let t: Table<'_, TypeId<'_>> = Table::new(&d, 2, 2);
        let ids: Vec<_> = t.iter().map(|x| x.descriptor_idx()).collect();
        assert_eq!(ids, [StringIdx(1), StringIdx(2)]);
        assert_eq!(t.get(1).unwrap().offset(), 6);
    }
}
