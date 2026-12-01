//! Annotations: directories, sets, items, and the system annotations.
//!
//! A class's `annotations_directory_item` points at the annotation set of the
//! class and of each annotated field, method and method parameter list. A set
//! is a list of offsets to `annotation_item`s; an item is a visibility byte
//! and an `encoded_annotation`.
//!
//! Sources: `art/libdexfile/dex/dex_file_structs.h`
//! (`AnnotationsDirectoryItem`, `FieldAnnotationsItem`,
//! `MethodAnnotationsItem`, `ParameterAnnotationsItem`, `AnnotationSetItem`,
//! `AnnotationSetRefList`, `AnnotationItem`), `dex_file.h`
//! (`kDexVisibility*`). The system annotations are those of the
//! `dalvik.annotation` package that the platform reads (the DEX format
//! documentation, "System annotations").

use crate::{
    blob::Blob,
    error::{Error, Result},
    limits::Limits,
    reader::{bytes_at, u8_at, u32_at},
    table::Table,
};

use super::{
    Dex,
    ids::{FieldIdx, MethodIdx, StringIdx, TypeIdx},
    value::{EncodedAnnotation, EncodedArray, EncodedValue},
};

fixed_view! {
    /// The header of an `annotations_directory_item`. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 4 | `class_annotations_off` |
    /// | 4 | 4 | `fields_size` |
    /// | 8 | 4 | `annotated_methods_size` |
    /// | 12 | 4 | `annotated_parameters_size` |
    /// | 16 | 8 x `fields_size` | `field_annotations` |
    /// | | 8 x `annotated_methods_size` | `method_annotations` |
    /// | | 8 x `annotated_parameters_size` | `parameter_annotations` |
    ///
    /// Source: `dex_file_structs.h`, `AnnotationsDirectoryItem`.
    pub struct AnnotationsDirectoryHeader, 16, "dex annotations_directory_item";
}

impl AnnotationsDirectoryHeader<'_> {
    /// Returns the offset of the class's annotation set, zero for none.
    pub fn class_annotations_off(&self) -> u32 {
        self.field_u32(0)
    }

    /// Returns the number of annotated fields.
    pub fn fields_size(&self) -> u32 {
        self.field_u32(4)
    }

    /// Returns the number of annotated methods.
    pub fn methods_size(&self) -> u32 {
        self.field_u32(8)
    }

    /// Returns the number of methods with annotated parameters.
    pub fn parameters_size(&self) -> u32 {
        self.field_u32(12)
    }
}

fixed_view! {
    /// A `field_annotation`, `method_annotation` or `parameter_annotation`:
    /// a member index and an offset. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 4 | `field_idx` or `method_idx` |
    /// | 4 | 4 | `annotations_off` (a set, or for parameters a set ref list) |
    ///
    /// Source: `dex_file_structs.h`, `FieldAnnotationsItem` and its siblings.
    pub struct MemberAnnotations, 8, "dex member annotations item";
}

impl MemberAnnotations<'_> {
    /// Returns the stored member index (a field or a method by the table).
    pub fn member_idx(&self) -> u32 {
        self.field_u32(0)
    }

    /// Returns the field index, for an entry of the field table.
    pub fn field_idx(&self) -> FieldIdx {
        FieldIdx(self.member_idx())
    }

    /// Returns the method index, for an entry of the method or parameter table.
    pub fn method_idx(&self) -> MethodIdx {
        MethodIdx(self.member_idx())
    }

    /// Returns the offset of the annotations.
    pub fn annotations_off(&self) -> u32 {
        self.field_u32(4)
    }
}

/// An `annotations_directory_item`.
#[derive(Debug, Clone, Copy)]
pub struct AnnotationsDirectory<'a> {
    /// The header.
    header: AnnotationsDirectoryHeader<'a>,
    /// The annotated fields.
    fields: Table<'a, MemberAnnotations<'a>>,
    /// The annotated methods.
    methods: Table<'a, MemberAnnotations<'a>>,
    /// The methods with annotated parameters.
    parameters: Table<'a, MemberAnnotations<'a>>,
}

impl<'a> AnnotationsDirectory<'a> {
    /// Returns the directory at `offset` of `data`; the three tables are
    /// clamped to the data.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if the header does not fit.
    pub fn parse(data: &'a [u8], offset: usize) -> Result<Self> {
        let header = AnnotationsDirectoryHeader::parse(data, offset)?;
        let size = |n: u32| usize::try_from(n).unwrap_or(usize::MAX).saturating_mul(8);
        let fields_at = offset.saturating_add(16);
        let methods_at = fields_at.saturating_add(size(header.fields_size()));
        let params_at = methods_at.saturating_add(size(header.methods_size()));
        Ok(AnnotationsDirectory {
            header,
            fields: Table::new(data, fields_at, header.fields_size()),
            methods: Table::new(data, methods_at, header.methods_size()),
            parameters: Table::new(data, params_at, header.parameters_size()),
        })
    }

    /// Returns the header.
    pub fn header(&self) -> AnnotationsDirectoryHeader<'a> {
        self.header
    }

    /// Returns the offset of the class's annotation set, zero for none.
    pub fn class_annotations_off(&self) -> u32 {
        self.header.class_annotations_off()
    }

    /// Returns the annotated fields.
    pub fn fields(&self) -> Table<'a, MemberAnnotations<'a>> {
        self.fields
    }

    /// Returns the annotated methods.
    pub fn methods(&self) -> Table<'a, MemberAnnotations<'a>> {
        self.methods
    }

    /// Returns the methods with annotated parameters.
    pub fn parameters(&self) -> Table<'a, MemberAnnotations<'a>> {
        self.parameters
    }

    /// Returns the offset just past the directory, from its declared counts.
    pub fn end(&self) -> usize {
        let size = |n: u32| usize::try_from(n).unwrap_or(usize::MAX).saturating_mul(8);
        self.header
            .offset()
            .saturating_add(16)
            .saturating_add(size(self.header.fields_size()))
            .saturating_add(size(self.header.methods_size()))
            .saturating_add(size(self.header.parameters_size()))
    }
}

fixed_view! {
    /// One offset of an annotation set or set ref list. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 4 | `annotation_off` (or `annotations_off` of a ref) |
    ///
    /// Source: `dex_file_structs.h`, `AnnotationSetItem`, `AnnotationSetRefItem`.
    pub struct OffsetItem, 4, "dex annotation offset item";
}

impl OffsetItem<'_> {
    /// Returns the offset.
    pub fn off(&self) -> u32 {
        self.field_u32(0)
    }
}

/// Returns the counted list of offsets at `offset` (set or set ref list).
fn offset_list<'a>(
    data: &'a [u8],
    offset: usize,
    what: &'static str,
) -> Result<Table<'a, OffsetItem<'a>>> {
    let count = bytes_at(data, offset, 4, what).map(|b| u32_at(b, 0).unwrap_or(0))?;
    Ok(Table::new(data, offset.saturating_add(4), count))
}

/// An `annotation_set_item`: offsets of annotation items. Table.
#[derive(Debug, Clone, Copy)]
pub struct AnnotationSet<'a> {
    /// The data.
    data: Blob<&'a [u8]>,
    /// Offset of the set.
    offset: usize,
    /// The entries.
    entries: Table<'a, OffsetItem<'a>>,
    /// The caller's limits, for the items.
    limits: Limits,
}

impl<'a> AnnotationSet<'a> {
    /// Returns the set at `offset` of `data`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if the count does not fit.
    pub fn parse(data: &'a [u8], offset: usize, limits: &Limits) -> Result<Self> {
        Ok(AnnotationSet {
            data: Blob(data),
            offset,
            entries: offset_list(data, offset, "dex annotation_set_item.size")?,
            limits: *limits,
        })
    }

    /// Returns the offset of the set.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the offsets of the annotation items.
    pub fn entries(&self) -> Table<'a, OffsetItem<'a>> {
        self.entries
    }

    /// Returns the annotation items in order.
    pub fn iter(&self) -> impl Iterator<Item = Result<AnnotationItem<'a>>> + 'a {
        let data = self.data.0;
        let limits = self.limits;
        self.entries.iter().map(move |e| {
            AnnotationItem::parse(
                data,
                usize::try_from(e.off()).unwrap_or(usize::MAX),
                &limits,
            )
        })
    }
}

/// An `annotation_set_ref_list`: one annotation set per parameter. Table.
#[derive(Debug, Clone, Copy)]
pub struct AnnotationSetRefList<'a> {
    /// The data.
    data: Blob<&'a [u8]>,
    /// Offset of the list.
    offset: usize,
    /// The entries (zero: no annotations for that parameter).
    entries: Table<'a, OffsetItem<'a>>,
    /// The caller's limits.
    limits: Limits,
}

impl<'a> AnnotationSetRefList<'a> {
    /// Returns the list at `offset` of `data`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if the count does not fit.
    pub fn parse(data: &'a [u8], offset: usize, limits: &Limits) -> Result<Self> {
        Ok(AnnotationSetRefList {
            data: Blob(data),
            offset,
            entries: offset_list(data, offset, "dex annotation_set_ref_list.size")?,
            limits: *limits,
        })
    }

    /// Returns the offset of the list.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the offsets of the sets.
    pub fn entries(&self) -> Table<'a, OffsetItem<'a>> {
        self.entries
    }

    /// Returns the set of each parameter (`None` for a zero offset).
    pub fn iter(&self) -> impl Iterator<Item = Result<Option<AnnotationSet<'a>>>> + 'a {
        let data = self.data.0;
        let limits = self.limits;
        self.entries.iter().map(move |e| match e.off() {
            0 => Ok(None),
            off => AnnotationSet::parse(data, usize::try_from(off).unwrap_or(usize::MAX), &limits)
                .map(Some),
        })
    }
}

/// The visibility of an annotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Visibility {
    /// `VISIBILITY_BUILD` (0).
    Build,
    /// `VISIBILITY_RUNTIME` (1).
    Runtime,
    /// `VISIBILITY_SYSTEM` (2).
    System,
    /// A value ART does not define.
    Unknown(u8),
}

impl Visibility {
    /// Returns the visibility of a stored byte.
    pub fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Visibility::Build,
            1 => Visibility::Runtime,
            2 => Visibility::System,
            other => Visibility::Unknown(other),
        }
    }
}

/// An `annotation_item`: a visibility and an annotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnnotationItem<'a> {
    /// Offset of the item.
    offset: usize,
    /// The stored visibility.
    visibility: u8,
    /// The annotation.
    annotation: EncodedAnnotation<'a>,
}

impl<'a> AnnotationItem<'a> {
    /// Returns the item at `offset` of `data`.
    ///
    /// # Errors
    ///
    /// The errors of reading the visibility and [`EncodedAnnotation::parse`].
    pub fn parse(data: &'a [u8], offset: usize, limits: &Limits) -> Result<Self> {
        let visibility = u8_at(data, offset).ok_or(Error::Truncated {
            what: "dex annotation_item.visibility",
            offset,
            needed: 1,
            available: 0,
        })?;
        let annotation = EncodedAnnotation::parse(data, offset.saturating_add(1), limits)?;
        Ok(AnnotationItem {
            offset,
            visibility,
            annotation,
        })
    }

    /// Returns the offset of the item.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the visibility.
    pub fn visibility(&self) -> Visibility {
        Visibility::from_raw(self.visibility)
    }

    /// Returns the annotation.
    pub fn annotation(&self) -> EncodedAnnotation<'a> {
        self.annotation
    }

    /// Returns the annotation's type.
    pub fn type_idx(&self) -> TypeIdx {
        self.annotation.type_idx()
    }
}

/// A system annotation of the `dalvik.annotation` package, decoded.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SystemAnnotation<'a> {
    /// `AnnotationDefault`: the defaults of an annotation type's elements.
    AnnotationDefault(EncodedAnnotation<'a>),
    /// `EnclosingClass`: the class a class is lexically in.
    EnclosingClass(TypeIdx),
    /// `EnclosingMethod`: the method a class is lexically in.
    EnclosingMethod(MethodIdx),
    /// `InnerClass`: the simple name (`None` for an anonymous class) and the
    /// access flags as declared in source.
    InnerClass {
        /// The simple name.
        name: Option<StringIdx>,
        /// The access flags.
        access_flags: i32,
    },
    /// `MemberClasses`: the member classes, an array of types.
    MemberClasses(EncodedArray<'a>),
    /// `MethodParameters`: names and access flags of the parameters.
    MethodParameters {
        /// The names (strings or nulls).
        names: Option<EncodedArray<'a>>,
        /// The access flags (ints).
        access_flags: Option<EncodedArray<'a>>,
    },
    /// `Signature`: the generic signature, an array of string pieces.
    Signature(EncodedArray<'a>),
    /// `Throws`: the declared exceptions, an array of types.
    Throws(EncodedArray<'a>),
    /// Another `dalvik.annotation` type, or one whose elements are not the
    /// expected shape; read it through [`AnnotationItem::annotation`].
    Other,
}

impl<'a> Dex<'a> {
    /// Returns the value of element `name` of `annotation`, comparing names
    /// by their bytes.
    ///
    /// # Errors
    ///
    /// The first error reading the elements or their names.
    pub fn annotation_element(
        &self,
        annotation: &EncodedAnnotation<'a>,
        name: &[u8],
    ) -> Result<Option<EncodedValue<'a>>> {
        for e in annotation.elements() {
            let e = e?;
            if self.string(e.name)?.raw() == name {
                return Ok(Some(e.value));
            }
        }
        Ok(None)
    }

    /// Decodes `item` as a system annotation, or returns `None` when its type
    /// is not in `dalvik.annotation`.
    ///
    /// # Errors
    ///
    /// The errors of resolving the type and reading the elements.
    pub fn system_annotation(
        &self,
        item: &AnnotationItem<'a>,
    ) -> Result<Option<SystemAnnotation<'a>>> {
        let ty = self.type_descriptor(item.type_idx())?;
        let Some(name) = ty.raw().strip_prefix(b"Ldalvik/annotation/") else {
            return Ok(None);
        };
        let a = item.annotation();
        let value = self.annotation_element(&a, b"value")?;
        let decoded = match (name, value) {
            (b"AnnotationDefault;", Some(EncodedValue::Annotation(d))) => {
                SystemAnnotation::AnnotationDefault(d)
            }
            (b"EnclosingClass;", Some(EncodedValue::Type(t))) => {
                SystemAnnotation::EnclosingClass(t)
            }
            (b"EnclosingMethod;", Some(EncodedValue::Method(m))) => {
                SystemAnnotation::EnclosingMethod(m)
            }
            (b"MemberClasses;", Some(EncodedValue::Array(v))) => SystemAnnotation::MemberClasses(v),
            (b"Signature;", Some(EncodedValue::Array(v))) => SystemAnnotation::Signature(v),
            (b"Throws;", Some(EncodedValue::Array(v))) => SystemAnnotation::Throws(v),
            (b"InnerClass;", _) => {
                let name = match self.annotation_element(&a, b"name")? {
                    Some(EncodedValue::String(s)) => Some(s),
                    _ => None,
                };
                match self.annotation_element(&a, b"accessFlags")? {
                    Some(EncodedValue::Int(f)) => SystemAnnotation::InnerClass {
                        name,
                        access_flags: f,
                    },
                    _ => SystemAnnotation::Other,
                }
            }
            (b"MethodParameters;", _) => {
                let array = |v: Option<EncodedValue<'a>>| match v {
                    Some(EncodedValue::Array(a)) => Some(a),
                    _ => None,
                };
                SystemAnnotation::MethodParameters {
                    names: array(self.annotation_element(&a, b"names")?),
                    access_flags: array(self.annotation_element(&a, b"accessFlags")?),
                }
            }
            _ => SystemAnnotation::Other,
        };
        Ok(Some(decoded))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_tables_follow_the_header() {
        let mut d = vec![0xee; 2];
        for v in [0x40_u32, 1, 1, 1] {
            d.extend_from_slice(&v.to_le_bytes());
        }
        for (i, o) in [(3_u32, 0x50_u32), (4, 0x60), (5, 0x70)] {
            d.extend_from_slice(&i.to_le_bytes());
            d.extend_from_slice(&o.to_le_bytes());
        }
        let dir = AnnotationsDirectory::parse(&d, 2).unwrap();
        assert_eq!(dir.class_annotations_off(), 0x40);
        assert_eq!(dir.fields().get(0).unwrap().field_idx(), FieldIdx(3));
        assert_eq!(dir.methods().get(0).unwrap().method_idx(), MethodIdx(4));
        let p = dir.parameters().get(0).unwrap();
        assert_eq!((p.member_idx(), p.annotations_off()), (5, 0x70));
        assert_eq!(dir.end(), d.len());
        assert_eq!(dir.header().parameters_size(), 1);
        assert!(AnnotationsDirectory::parse(&d[..17], 2).is_err());
    }

    #[test]
    fn sets_refs_and_items() {
        // set at 4: one entry -> item at 12; ref list at 20: [0, set at 4].
        let mut d = vec![0xee; 4];
        d.extend_from_slice(&1_u32.to_le_bytes());
        d.extend_from_slice(&12_u32.to_le_bytes());
        d.extend_from_slice(&[1, 7, 1, 2, 0x3f]); // runtime, type 7, 1 element: name 2 = true
        d.extend_from_slice(&[0, 0, 0]);
        d.extend_from_slice(&2_u32.to_le_bytes());
        d.extend_from_slice(&0_u32.to_le_bytes());
        d.extend_from_slice(&4_u32.to_le_bytes());
        let set = AnnotationSet::parse(&d, 4, &Limits::NONE).unwrap();
        let items: Vec<_> = set.iter().map(|i| i.unwrap()).collect();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].visibility(), Visibility::Runtime);
        assert_eq!(items[0].type_idx(), TypeIdx(7));
        assert_eq!(
            items[0].annotation().element(StringIdx(2)).unwrap(),
            Some(EncodedValue::Boolean(true))
        );
        let refs = AnnotationSetRefList::parse(&d, 20, &Limits::NONE).unwrap();
        let sets: Vec<_> = refs
            .iter()
            .map(|s| s.unwrap().map(|s| s.offset()))
            .collect();
        assert_eq!(sets, [None, Some(4)]);
        assert_eq!(Visibility::from_raw(9), Visibility::Unknown(9));
        assert!(AnnotationItem::parse(&d, 100, &Limits::NONE).is_err());
    }
}
