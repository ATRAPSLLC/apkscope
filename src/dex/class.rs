//! Classes and their members: `class_def_item` and `class_data_item`.
//!
//! A `class_data_item` is four ULEB128 counts (static fields, instance fields,
//! direct methods, virtual methods) followed by the members in that order.
//! Each member stores its index as a difference from the previous member of
//! the same list; the first stores it whole.
//!
//! Sources: `art/libdexfile/dex/class_accessor.h` and
//! `class_accessor-inl.h` (`ClassAccessor`, the reading order and the index
//! deltas), `dex_file_verifier.cc` (`CheckIntraClassDataItem`).

use core::iter::FusedIterator;

use crate::{
    blob::Blob,
    error::{Error, Result},
    leb,
    limits::Limits,
};

use super::{
    Dex,
    annotation::AnnotationsDirectory,
    flags::AccessFlags,
    ids::{ClassDef, ClassIdx, FieldIdx, MethodIdx, StringIdx, TypeIdx, TypeList},
    mutf8::DexStr,
    value::EncodedArray,
};

/// A `class_data_item`: the counts and the start of the member stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassData<'a> {
    /// The data.
    data: Blob<&'a [u8]>,
    /// Offset of the item.
    offset: usize,
    /// Number of static fields.
    static_fields: u32,
    /// Number of instance fields.
    instance_fields: u32,
    /// Number of direct methods.
    direct_methods: u32,
    /// Number of virtual methods.
    virtual_methods: u32,
    /// Offset of the first member.
    members: usize,
    /// The number of field ids a field index must stay below, if bounded.
    field_ids: Option<u32>,
    /// The number of method ids a method index must stay below, if bounded.
    method_ids: Option<u32>,
}

impl<'a> ClassData<'a> {
    /// Returns the class data at `offset` of `data`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if the four counts do not fit.
    pub fn parse(data: &'a [u8], offset: usize) -> Result<Self> {
        let mut pos = offset;
        let mut counts = [0_u32; 4];
        for count in &mut counts {
            let v = leb::uleb128(data, pos, "dex class_data_item counts")?;
            *count = v.value;
            pos = pos.saturating_add(v.len);
        }
        let [
            static_fields,
            instance_fields,
            direct_methods,
            virtual_methods,
        ] = counts;
        Ok(ClassData {
            data: Blob(data),
            offset,
            static_fields,
            instance_fields,
            direct_methods,
            virtual_methods,
            members: pos,
            field_ids: None,
            method_ids: None,
        })
    }

    /// Returns the class data with its member indices bounded by a file's
    /// `field_ids_size` and `method_ids_size`: a member stream ends with
    /// [`Error::BadIndex`] at the first index not below its table's size,
    /// as `CheckIntraClassDataItemFields` and `...Methods` refuse it (the
    /// later indices are differences from it, so none of them is
    /// meaningful). [`ClassData::parse`] alone bounds nothing.
    pub fn bounded(self, field_ids: u32, method_ids: u32) -> Self {
        ClassData {
            field_ids: Some(field_ids),
            method_ids: Some(method_ids),
            ..self
        }
    }

    /// Returns the offset of the item.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the number of static fields.
    pub fn static_fields_size(&self) -> u32 {
        self.static_fields
    }

    /// Returns the number of instance fields.
    pub fn instance_fields_size(&self) -> u32 {
        self.instance_fields
    }

    /// Returns the number of direct methods.
    pub fn direct_methods_size(&self) -> u32 {
        self.direct_methods
    }

    /// Returns the number of virtual methods.
    pub fn virtual_methods_size(&self) -> u32 {
        self.virtual_methods
    }

    /// Returns the fields: static, then instance.
    pub fn fields(&self) -> Fields<'a> {
        Fields {
            data: self.data,
            pos: self.members,
            static_left: self.static_fields,
            instance_left: self.instance_fields,
            last: None,
            position: 0,
            in_second: false,
            failed: false,
            bound: self.field_ids,
        }
    }

    /// Returns the methods: direct, then virtual. If the fields before them
    /// cannot be read, the first item is that error.
    pub fn methods(&self) -> Methods<'a> {
        let mut fields = self.fields();
        let mut failed = None;
        for f in fields.by_ref() {
            if let Err(e) = f {
                failed = Some(e);
            }
        }
        Methods {
            data: self.data,
            pos: fields.pos,
            direct_left: self.direct_methods,
            virtual_left: self.virtual_methods,
            last: None,
            position: 0,
            in_second: false,
            pending: failed,
            failed: false,
            bound: self.method_ids,
        }
    }

    /// Returns the offset just past the item.
    ///
    /// # Errors
    ///
    /// The first error of a member.
    pub fn end(&self) -> Result<usize> {
        let mut methods = self.methods();
        for m in methods.by_ref() {
            m?;
        }
        Ok(methods.pos)
    }
}

/// Adds an index difference to the previous index of a member list.
fn next_index(last: Option<u32>, diff: u32, offset: usize) -> Result<u32> {
    match last {
        None => Ok(diff),
        Some(prev) => prev.checked_add(diff).ok_or(Error::Malformed {
            what: "dex class_data_item index (overflow)",
            offset,
        }),
    }
}

/// One `encoded_field`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodedField {
    /// The field, with the differences summed.
    pub index: FieldIdx,
    /// The access flags.
    pub access_flags: AccessFlags,
    /// Whether the field is in the static list.
    pub is_static: bool,
    /// Position among the fields of the class (static first).
    pub position: u32,
    /// Offset of the member's encoding.
    pub offset: usize,
}

/// The fields of a [`ClassData`]. Fused after the first error.
#[derive(Debug, Clone)]
pub struct Fields<'a> {
    /// The data.
    data: Blob<&'a [u8]>,
    /// Offset of the next member.
    pos: usize,
    /// Static fields left.
    static_left: u32,
    /// Instance fields left.
    instance_left: u32,
    /// The previous index of the current list.
    last: Option<u32>,
    /// Position of the next field.
    position: u32,
    /// Whether the instance list has started.
    in_second: bool,
    /// Whether an error ended the stream.
    failed: bool,
    /// The number of field ids an index must stay below, if bounded.
    bound: Option<u32>,
}

impl Fields<'_> {
    /// Reads the field at the current position.
    fn read(&mut self, is_static: bool) -> Result<EncodedField> {
        let at = self.pos;
        let diff = leb::uleb128(self.data.0, at, "dex encoded_field.field_idx_diff")?;
        let flags_at = at.saturating_add(diff.len);
        let flags = leb::uleb128(self.data.0, flags_at, "dex encoded_field.access_flags")?;
        let index = next_index(self.last, diff.value, at)?;
        if let Some(count) = self.bound.filter(|&count| index >= count) {
            return Err(Error::BadIndex {
                what: "dex encoded_field.field_idx",
                index,
                count,
            });
        }
        self.last = Some(index);
        self.pos = flags_at.saturating_add(flags.len);
        let position = self.position;
        self.position = self.position.saturating_add(1);
        Ok(EncodedField {
            index: FieldIdx(index),
            access_flags: AccessFlags(flags.value),
            is_static,
            position,
            offset: at,
        })
    }
}

impl Iterator for Fields<'_> {
    type Item = Result<EncodedField>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        let is_static = if self.static_left > 0 {
            self.static_left = self.static_left.saturating_sub(1);
            true
        } else if self.instance_left > 0 {
            if !self.in_second {
                // The instance list stores its first index whole.
                self.in_second = true;
                self.last = None;
            }
            self.instance_left = self.instance_left.saturating_sub(1);
            false
        } else {
            return None;
        };
        let read = self.read(is_static);
        if read.is_err() {
            self.failed = true;
        }
        Some(read)
    }
}

impl FusedIterator for Fields<'_> {}

/// One `encoded_method`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodedMethod {
    /// The method, with the differences summed.
    pub index: MethodIdx,
    /// The access flags.
    pub access_flags: AccessFlags,
    /// The offset of the `code_item`, zero for none (abstract or native).
    pub code_off: u32,
    /// Whether the method is in the direct list.
    pub is_direct: bool,
    /// Position among the methods of the class (direct first).
    pub position: u32,
    /// Offset of the member's encoding.
    pub offset: usize,
}

/// The methods of a [`ClassData`]. Fused after the first error.
#[derive(Debug, Clone)]
pub struct Methods<'a> {
    /// The data.
    data: Blob<&'a [u8]>,
    /// Offset of the next member.
    pos: usize,
    /// Direct methods left.
    direct_left: u32,
    /// Virtual methods left.
    virtual_left: u32,
    /// The previous index of the current list.
    last: Option<u32>,
    /// Position of the next method.
    position: u32,
    /// Whether the virtual list has started.
    in_second: bool,
    /// An error of the fields, yielded first.
    pending: Option<Error>,
    /// Whether an error ended the stream.
    failed: bool,
    /// The number of method ids an index must stay below, if bounded.
    bound: Option<u32>,
}

impl Methods<'_> {
    /// Reads the method at the current position.
    fn read(&mut self, is_direct: bool) -> Result<EncodedMethod> {
        let at = self.pos;
        let diff = leb::uleb128(self.data.0, at, "dex encoded_method.method_idx_diff")?;
        let flags_at = at.saturating_add(diff.len);
        let flags = leb::uleb128(self.data.0, flags_at, "dex encoded_method.access_flags")?;
        let code_at = flags_at.saturating_add(flags.len);
        let code = leb::uleb128(self.data.0, code_at, "dex encoded_method.code_off")?;
        let index = next_index(self.last, diff.value, at)?;
        if let Some(count) = self.bound.filter(|&count| index >= count) {
            return Err(Error::BadIndex {
                what: "dex encoded_method.method_idx",
                index,
                count,
            });
        }
        self.last = Some(index);
        self.pos = code_at.saturating_add(code.len);
        let position = self.position;
        self.position = self.position.saturating_add(1);
        Ok(EncodedMethod {
            index: MethodIdx(index),
            access_flags: AccessFlags(flags.value),
            code_off: code.value,
            is_direct,
            position,
            offset: at,
        })
    }
}

impl Iterator for Methods<'_> {
    type Item = Result<EncodedMethod>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        if let Some(e) = self.pending.take() {
            self.failed = true;
            return Some(Err(e));
        }
        let is_direct = if self.direct_left > 0 {
            self.direct_left = self.direct_left.saturating_sub(1);
            true
        } else if self.virtual_left > 0 {
            if !self.in_second {
                // The virtual list stores its first index whole.
                self.in_second = true;
                self.last = None;
            }
            self.virtual_left = self.virtual_left.saturating_sub(1);
            false
        } else {
            return None;
        };
        let read = self.read(is_direct);
        if read.is_err() {
            self.failed = true;
        }
        Some(read)
    }
}

impl FusedIterator for Methods<'_> {}

/// A class defined by a DEX file: its `class_def_item` and accessors.
#[derive(Debug, Clone, Copy)]
pub struct Class<'d, 'a> {
    /// The file.
    dex: &'d Dex<'a>,
    /// The definition.
    def: ClassDef<'a>,
    /// Position of the definition in `class_defs`.
    index: ClassIdx,
}

impl<'d, 'a> Class<'d, 'a> {
    /// Returns the class of `def` at `index` of `dex`.
    fn new(dex: &'d Dex<'a>, def: ClassDef<'a>, index: ClassIdx) -> Self {
        Class { dex, def, index }
    }

    /// Returns the position of the definition in `class_defs`.
    pub fn index(&self) -> ClassIdx {
        self.index
    }

    /// Returns the `class_def_item`.
    pub fn def(&self) -> ClassDef<'a> {
        self.def
    }

    /// Returns the class's type.
    pub fn type_idx(&self) -> TypeIdx {
        self.def.class_idx()
    }

    /// Returns the class's descriptor.
    ///
    /// # Errors
    ///
    /// The errors of [`Dex::type_descriptor`].
    pub fn descriptor(&self) -> Result<DexStr<'a>> {
        self.dex.type_descriptor(self.type_idx())
    }

    /// Returns the access flags.
    pub fn access_flags(&self) -> AccessFlags {
        AccessFlags(self.def.access_flags())
    }

    /// Returns the superclass, if any.
    pub fn superclass(&self) -> Option<TypeIdx> {
        self.def.superclass_idx()
    }

    /// Returns the interfaces.
    ///
    /// # Errors
    ///
    /// The errors of [`TypeList::parse`].
    pub fn interfaces(&self) -> Result<TypeList<'a>> {
        self.dex.type_list(self.def.interfaces_off())
    }

    /// Returns the source file name's index, if any.
    pub fn source_file_idx(&self) -> Option<StringIdx> {
        self.def.source_file_idx()
    }

    /// Returns the source file name, if any.
    ///
    /// # Errors
    ///
    /// The errors of [`Dex::string`].
    pub fn source_file(&self) -> Result<Option<DexStr<'a>>> {
        self.source_file_idx()
            .map(|i| self.dex.string(i))
            .transpose()
    }

    /// Returns the annotations directory, or `None` for none.
    ///
    /// # Errors
    ///
    /// The errors of [`AnnotationsDirectory::parse`].
    pub fn annotations(&self) -> Result<Option<AnnotationsDirectory<'a>>> {
        match self.def.annotations_off() {
            0 => Ok(None),
            off => self.dex.annotations_directory_at(off).map(Some),
        }
    }

    /// Returns the static values, or `None` for none.
    ///
    /// # Errors
    ///
    /// The errors of [`EncodedArray::parse`].
    pub fn static_values(&self, limits: &Limits) -> Result<Option<EncodedArray<'a>>> {
        match self.def.static_values_off() {
            0 => Ok(None),
            off => self.dex.encoded_array_at(off, limits).map(Some),
        }
    }

    /// Returns the class data, or `None` for a class without members. Its
    /// member indices are bounded by the file's id tables
    /// ([`ClassData::bounded`]).
    ///
    /// # Errors
    ///
    /// The errors of [`ClassData::parse`].
    pub fn data(&self) -> Result<Option<ClassData<'a>>> {
        match self.def.class_data_off() {
            0 => Ok(None),
            off => ClassData::parse(self.dex.data(), usize::try_from(off).unwrap_or(usize::MAX))
                .map(|c| {
                    c.bounded(
                        self.dex.header().field_ids_size(),
                        self.dex.header().method_ids_size(),
                    )
                })
                .map(Some),
        }
    }
}

/// The classes of a DEX file, in `class_defs` order.
#[derive(Debug, Clone)]
pub struct Classes<'d, 'a> {
    /// The file.
    dex: &'d Dex<'a>,
    /// Index of the next class.
    next: usize,
}

impl<'d, 'a> Iterator for Classes<'d, 'a> {
    type Item = Class<'d, 'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let def = self.dex.class_defs().get(self.next)?;
        let index = ClassIdx(u32::try_from(self.next).unwrap_or(u32::MAX));
        self.next = self.next.saturating_add(1);
        Some(Class::new(self.dex, def, index))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.dex.class_defs().len().saturating_sub(self.next);
        (n, Some(n))
    }
}

impl ExactSizeIterator for Classes<'_, '_> {}

impl FusedIterator for Classes<'_, '_> {}

impl<'a> Dex<'a> {
    /// Returns the classes, in `class_defs` order.
    pub fn classes<'d>(&'d self) -> Classes<'d, 'a> {
        Classes { dex: self, next: 0 }
    }

    /// Returns the class at `idx` of `class_defs`.
    ///
    /// # Errors
    ///
    /// [`Error::BadIndex`] for an index out of range.
    pub fn class<'d>(&'d self, idx: ClassIdx) -> Result<Class<'d, 'a>> {
        let def = Self::item(self.class_defs(), idx.get(), "dex class_def index")?;
        Ok(Class::new(self, def, idx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn members_sum_their_differences_per_list() {
        // 1 static, 2 instance, 1 direct, 2 virtual.
        let d = [
            1, 2, 1, 2, // counts
            5, 0x19, // static field 5, PUBLIC STATIC FINAL
            3, 1, 2, 2, // instance fields 3, 5
            7, 0x81, 0x80, 0x04, 0x10, // direct method 7, 0x10001, code 16
            4, 1, 0x20, 2, 0x81, 0x08, 0, // virtual methods 4, 6 (0x401, no code)
        ];
        let c = ClassData::parse(&d, 0).unwrap();
        assert_eq!(
            (
                c.static_fields_size(),
                c.instance_fields_size(),
                c.direct_methods_size(),
                c.virtual_methods_size()
            ),
            (1, 2, 1, 2)
        );
        let fields: Vec<_> = c.fields().map(|f| f.unwrap()).collect();
        assert_eq!(
            fields.iter().map(|f| f.index.0).collect::<Vec<_>>(),
            [5, 3, 5]
        );
        assert_eq!(
            fields.iter().map(|f| f.is_static).collect::<Vec<_>>(),
            [true, false, false]
        );
        assert_eq!(fields[0].access_flags, AccessFlags(0x19));
        let methods: Vec<_> = c.methods().map(|m| m.unwrap()).collect();
        assert_eq!(
            methods.iter().map(|m| m.index.0).collect::<Vec<_>>(),
            [7, 4, 6]
        );
        assert_eq!(methods[0].access_flags, AccessFlags(0x10001));
        assert_eq!(methods[0].code_off, 16);
        assert!(methods[0].is_direct && !methods[1].is_direct);
        assert_eq!(methods[2].position, 2);
        assert_eq!(c.end().unwrap(), d.len());
    }

    #[test]
    fn truncated_members_end_the_stream() {
        let d = [0, 0, 1, 0, 7, 1];
        let c = ClassData::parse(&d, 0).unwrap();
        let mut m = c.methods();
        assert!(m.next().unwrap().is_err());
        assert!(m.next().is_none());
        let d = [1, 0, 1, 0, 0x80];
        let c = ClassData::parse(&d, 0).unwrap();
        let mut m = c.methods();
        assert!(m.next().unwrap().is_err());
        assert!(m.next().is_none());
        assert!(ClassData::parse(&[1, 0, 0], 0).is_err());
    }

    #[test]
    fn index_overflow_is_malformed() {
        let d = [0, 0, 2, 0, 0x80, 0x80, 0x80, 0x80, 0x0f, 1, 0, 1, 1, 0];
        let c = ClassData::parse(&d, 0).unwrap();
        let mut m = c.methods();
        assert_eq!(m.next().unwrap().unwrap().index, MethodIdx(0xf000_0000));
        assert!(m.next().unwrap().is_ok());
        let d = [0, 0, 2, 0, 0xff, 0xff, 0xff, 0xff, 0x0f, 1, 0, 1, 1, 0];
        let c = ClassData::parse(&d, 0).unwrap();
        let mut m = c.methods();
        assert!(m.next().unwrap().is_ok());
        assert!(matches!(m.next().unwrap(), Err(Error::Malformed { .. })));
    }

    #[test]
    fn member_indices_past_the_id_tables_end_the_stream() {
        // One static field (index 2) and two direct methods (5, then 5 + 3).
        let d = [1, 0, 2, 0, 2, 0x08, 5, 0x01, 0, 3, 0x01, 0];
        let c = ClassData::parse(&d, 0).unwrap();
        // Unbounded: everything reads.
        assert_eq!(
            c.methods().map(|m| m.unwrap().index.0).collect::<Vec<_>>(),
            [5, 8]
        );
        // Within the bounds: the same.
        let b = c.bounded(3, 9);
        assert_eq!(
            b.fields().map(|f| f.unwrap().index.0).collect::<Vec<_>>(),
            [2]
        );
        assert_eq!(
            b.methods().map(|m| m.unwrap().index.0).collect::<Vec<_>>(),
            [5, 8]
        );
        // The second method past 8 method ids: an error, then nothing.
        let mut m = c.bounded(3, 8).methods();
        assert_eq!(m.next().unwrap().unwrap().index.0, 5);
        assert!(matches!(
            m.next(),
            Some(Err(Error::BadIndex {
                index: 8,
                count: 8,
                ..
            }))
        ));
        assert!(m.next().is_none());
        // The field past 2 field ids: the fields end, and the methods
        // start with that error.
        let b = c.bounded(2, 9);
        assert!(matches!(
            b.fields().next(),
            Some(Err(Error::BadIndex {
                index: 2,
                count: 2,
                ..
            }))
        ));
        let mut m = b.methods();
        assert!(matches!(m.next(), Some(Err(Error::BadIndex { .. }))));
        assert!(m.next().is_none());
        assert!(b.end().is_err());
    }
}
