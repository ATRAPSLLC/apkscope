//! Encoded values: `encoded_value`, `encoded_array`, `encoded_annotation`.
//!
//! An encoded value is a header byte (`value_arg << 5 | value_type`) and
//! `value_arg + 1` bytes of payload for the numeric and index types, an
//! `encoded_array` or `encoded_annotation` for the nested types, or nothing
//! for `null` and `boolean` (whose value is `value_arg`).
//!
//! Sources: `art/libdexfile/dex/dex_file.h` (`kDexAnnotation*` type codes),
//! `dex_file_verifier.cc` (`CheckEncodedValue`: the `value_arg` range of
//! each type), `dex_file-inl.h` and `class_accessor-inl.h` (how ART reads:
//! signed types sign-extend, `char` and indices zero-extend, `float` and
//! `double` are zero-extended to the right).
//!
//! Arrays and annotations are read lazily: the value holds its byte range and
//! yields children on demand. Nesting is bounded by
//! [`Limits::value_depth`](crate::limits::Limits::value_depth).

use core::iter::FusedIterator;

use crate::{
    blob::Blob,
    error::{Error, Result},
    leb,
    limits::Limits,
    reader::bytes_at,
};

use super::ids::{FieldIdx, MethodHandleIdx, MethodIdx, ProtoIdx, StringIdx, TypeIdx};

/// The `value_type` codes (`kDexAnnotation*`).
mod code {
    /// `VALUE_BYTE`.
    pub const BYTE: u8 = 0x00;
    /// `VALUE_SHORT`.
    pub const SHORT: u8 = 0x02;
    /// `VALUE_CHAR`.
    pub const CHAR: u8 = 0x03;
    /// `VALUE_INT`.
    pub const INT: u8 = 0x04;
    /// `VALUE_LONG`.
    pub const LONG: u8 = 0x06;
    /// `VALUE_FLOAT`.
    pub const FLOAT: u8 = 0x10;
    /// `VALUE_DOUBLE`.
    pub const DOUBLE: u8 = 0x11;
    /// `VALUE_METHOD_TYPE`.
    pub const METHOD_TYPE: u8 = 0x15;
    /// `VALUE_METHOD_HANDLE`.
    pub const METHOD_HANDLE: u8 = 0x16;
    /// `VALUE_STRING`.
    pub const STRING: u8 = 0x17;
    /// `VALUE_TYPE`.
    pub const TYPE: u8 = 0x18;
    /// `VALUE_FIELD`.
    pub const FIELD: u8 = 0x19;
    /// `VALUE_METHOD`.
    pub const METHOD: u8 = 0x1a;
    /// `VALUE_ENUM`.
    pub const ENUM: u8 = 0x1b;
    /// `VALUE_ARRAY`.
    pub const ARRAY: u8 = 0x1c;
    /// `VALUE_ANNOTATION`.
    pub const ANNOTATION: u8 = 0x1d;
    /// `VALUE_NULL`.
    pub const NULL: u8 = 0x1e;
    /// `VALUE_BOOLEAN`.
    pub const BOOLEAN: u8 = 0x1f;
}

/// One decoded `encoded_value`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum EncodedValue<'a> {
    /// `VALUE_BYTE`.
    Byte(i8),
    /// `VALUE_SHORT`.
    Short(i16),
    /// `VALUE_CHAR`.
    Char(u16),
    /// `VALUE_INT`.
    Int(i32),
    /// `VALUE_LONG`.
    Long(i64),
    /// `VALUE_FLOAT`.
    Float(f32),
    /// `VALUE_DOUBLE`.
    Double(f64),
    /// `VALUE_METHOD_TYPE`: a prototype.
    MethodType(ProtoIdx),
    /// `VALUE_METHOD_HANDLE`.
    MethodHandle(MethodHandleIdx),
    /// `VALUE_STRING`.
    String(StringIdx),
    /// `VALUE_TYPE`.
    Type(TypeIdx),
    /// `VALUE_FIELD`.
    Field(FieldIdx),
    /// `VALUE_METHOD`.
    Method(MethodIdx),
    /// `VALUE_ENUM`: the field of the enum constant.
    Enum(FieldIdx),
    /// `VALUE_ARRAY`.
    Array(EncodedArray<'a>),
    /// `VALUE_ANNOTATION`.
    Annotation(EncodedAnnotation<'a>),
    /// `VALUE_NULL`.
    Null,
    /// `VALUE_BOOLEAN`.
    Boolean(bool),
}

/// Returns the largest `value_arg` ART's verifier allows for `value_type`,
/// or `None` for an unknown type.
fn max_arg(value_type: u8) -> Option<u8> {
    match value_type {
        code::BYTE | code::ARRAY | code::ANNOTATION | code::NULL => Some(0),
        code::SHORT | code::CHAR | code::BOOLEAN => Some(1),
        code::INT
        | code::FLOAT
        | code::METHOD_TYPE
        | code::METHOD_HANDLE
        | code::STRING
        | code::TYPE
        | code::FIELD
        | code::METHOD
        | code::ENUM => Some(3),
        code::LONG | code::DOUBLE => Some(7),
        _ => None,
    }
}

/// Reads `len` (1 to 8) little-endian bytes at `pos` as an unsigned value.
fn read_unsigned(data: &[u8], pos: usize, len: usize) -> Result<u64> {
    let bytes = bytes_at(data, pos, len, "dex encoded_value payload")?;
    Ok(bytes
        .iter()
        .rev()
        .fold(0_u64, |acc, &b| (acc << 8) | u64::from(b)))
}

/// Sign-extends the low `len` bytes of `raw`.
fn sign_extend(raw: u64, len: usize) -> i64 {
    let shift = 64_u32.saturating_sub(u32::try_from(len.saturating_mul(8)).unwrap_or(64));
    ((raw << shift) as i64) >> shift
}

/// Reads the `encoded_value` at `pos` of `data` at nesting `depth`, and
/// returns it with the position after it.
///
/// # Errors
///
/// [`Error::Truncated`] if the value runs past the data;
/// [`Error::Malformed`] for an unknown type or a `value_arg` the verifier
/// rejects; [`Error::LimitExceeded`] if nesting passes `max_depth`.
fn read_value<'a>(
    data: &'a [u8],
    pos: usize,
    depth: u32,
    max_depth: u32,
) -> Result<(EncodedValue<'a>, usize)> {
    let header = *data.get(pos).ok_or(Error::Truncated {
        what: "dex encoded_value",
        offset: pos,
        needed: 1,
        available: 0,
    })?;
    let value_type = header & 0x1f;
    let arg = header >> 5;
    let malformed = Error::Malformed {
        what: "dex encoded_value header",
        offset: pos,
    };
    let max = max_arg(value_type).ok_or(malformed)?;
    if arg > max {
        return Err(malformed);
    }
    let body = pos.saturating_add(1);
    let len = usize::from(arg).saturating_add(1);
    let after = body.saturating_add(len);
    let index = |raw: u64| u32::try_from(raw).unwrap_or(u32::MAX);
    let value = match value_type {
        code::BYTE => EncodedValue::Byte(sign_extend(read_unsigned(data, body, len)?, len) as i8),
        code::SHORT => {
            EncodedValue::Short(sign_extend(read_unsigned(data, body, len)?, len) as i16)
        }
        code::CHAR => EncodedValue::Char(read_unsigned(data, body, len)? as u16),
        code::INT => EncodedValue::Int(sign_extend(read_unsigned(data, body, len)?, len) as i32),
        code::LONG => EncodedValue::Long(sign_extend(read_unsigned(data, body, len)?, len)),
        code::FLOAT => {
            let raw = read_unsigned(data, body, len)? as u32;
            let shift = 32_u32.saturating_sub(u32::try_from(len.saturating_mul(8)).unwrap_or(32));
            EncodedValue::Float(f32::from_bits(raw << shift))
        }
        code::DOUBLE => {
            let raw = read_unsigned(data, body, len)?;
            let shift = 64_u32.saturating_sub(u32::try_from(len.saturating_mul(8)).unwrap_or(64));
            EncodedValue::Double(f64::from_bits(raw << shift))
        }
        code::METHOD_TYPE => {
            EncodedValue::MethodType(ProtoIdx(index(read_unsigned(data, body, len)?)))
        }
        code::METHOD_HANDLE => {
            EncodedValue::MethodHandle(MethodHandleIdx(index(read_unsigned(data, body, len)?)))
        }
        code::STRING => EncodedValue::String(StringIdx(index(read_unsigned(data, body, len)?))),
        code::TYPE => EncodedValue::Type(TypeIdx(index(read_unsigned(data, body, len)?))),
        code::FIELD => EncodedValue::Field(FieldIdx(index(read_unsigned(data, body, len)?))),
        code::METHOD => EncodedValue::Method(MethodIdx(index(read_unsigned(data, body, len)?))),
        code::ENUM => EncodedValue::Enum(FieldIdx(index(read_unsigned(data, body, len)?))),
        code::ARRAY => {
            let nested = depth.saturating_add(1);
            let array = EncodedArray::read(data, body, nested, max_depth)?;
            let end = array.end()?;
            return Ok((EncodedValue::Array(array), end));
        }
        code::ANNOTATION => {
            let nested = depth.saturating_add(1);
            let annotation = EncodedAnnotation::read(data, body, nested, max_depth)?;
            let end = annotation.end()?;
            return Ok((EncodedValue::Annotation(annotation), end));
        }
        code::NULL => return Ok((EncodedValue::Null, body)),
        _ => return Ok((EncodedValue::Boolean(arg != 0), body)),
    };
    Ok((value, after))
}

/// An `encoded_array`: a ULEB128 count and that many values. Stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodedArray<'a> {
    /// The data the array lies in.
    data: Blob<&'a [u8]>,
    /// Offset of the count.
    offset: usize,
    /// Offset of the first value.
    values: usize,
    /// The declared count.
    size: u32,
    /// Nesting depth of this array.
    depth: u32,
    /// The deepest nesting allowed.
    max_depth: u32,
}

impl<'a> EncodedArray<'a> {
    /// Returns the `encoded_array` (or `encoded_array_item`) at `offset` of
    /// `data`, its nesting bounded by `limits.value_depth`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if the count does not fit.
    pub fn parse(data: &'a [u8], offset: usize, limits: &Limits) -> Result<Self> {
        Self::read(data, offset, 0, limits.value_depth)
    }

    /// Returns the array at `offset` at nesting `depth`.
    ///
    /// # Errors
    ///
    /// [`Error::LimitExceeded`] past `max_depth`; [`Error::Truncated`] if the
    /// count does not fit.
    fn read(data: &'a [u8], offset: usize, depth: u32, max_depth: u32) -> Result<Self> {
        if depth > max_depth {
            return Err(Error::LimitExceeded {
                what: "value_depth",
                limit: u64::from(max_depth),
            });
        }
        let size = leb::uleb128(data, offset, "dex encoded_array.size")?;
        Ok(EncodedArray {
            data: Blob(data),
            offset,
            values: offset.saturating_add(size.len),
            size: size.value,
            depth,
            max_depth,
        })
    }

    /// Returns the offset of the array.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the declared number of values.
    pub fn len(&self) -> u32 {
        self.size
    }

    /// Returns whether the array declares no value.
    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    /// Returns the values.
    pub fn iter(&self) -> Values<'a> {
        Values {
            data: self.data,
            pos: self.values,
            left: self.size,
            depth: self.depth,
            max_depth: self.max_depth,
            failed: false,
        }
    }

    /// Returns the offset just past the array, by reading every value.
    ///
    /// # Errors
    ///
    /// The first error of a value.
    pub fn end(&self) -> Result<usize> {
        let mut values = self.iter();
        for v in values.by_ref() {
            v?;
        }
        Ok(values.pos)
    }
}

/// The values of an [`EncodedArray`].
///
/// Fused after the first error: a value of unknown length cannot be skipped.
#[derive(Debug, Clone)]
pub struct Values<'a> {
    /// The data.
    data: Blob<&'a [u8]>,
    /// Offset of the next value.
    pos: usize,
    /// Values left.
    left: u32,
    /// Nesting depth of the values' array.
    depth: u32,
    /// The deepest nesting allowed.
    max_depth: u32,
    /// Whether an error ended the stream.
    failed: bool,
}

impl<'a> Iterator for Values<'a> {
    type Item = Result<EncodedValue<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.left == 0 {
            return None;
        }
        self.left = self.left.saturating_sub(1);
        match read_value(self.data.0, self.pos, self.depth, self.max_depth) {
            Ok((value, next)) => {
                self.pos = next;
                Some(Ok(value))
            }
            Err(e) => {
                self.failed = true;
                Some(Err(e))
            }
        }
    }
}

impl FusedIterator for Values<'_> {}

/// An `encoded_annotation`: a type and named element values. Stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodedAnnotation<'a> {
    /// The data the annotation lies in.
    data: Blob<&'a [u8]>,
    /// Offset of the annotation (its `type_idx`).
    offset: usize,
    /// The annotation's type.
    type_idx: TypeIdx,
    /// The declared element count.
    size: u32,
    /// Offset of the first element.
    elements: usize,
    /// Nesting depth of this annotation.
    depth: u32,
    /// The deepest nesting allowed.
    max_depth: u32,
}

impl<'a> EncodedAnnotation<'a> {
    /// Returns the `encoded_annotation` at `offset` of `data`, its nesting
    /// bounded by `limits.value_depth`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if the type or the count does not fit.
    pub fn parse(data: &'a [u8], offset: usize, limits: &Limits) -> Result<Self> {
        Self::read(data, offset, 0, limits.value_depth)
    }

    /// Returns the annotation at `offset` at nesting `depth`.
    ///
    /// # Errors
    ///
    /// [`Error::LimitExceeded`] past `max_depth`; [`Error::Truncated`].
    fn read(data: &'a [u8], offset: usize, depth: u32, max_depth: u32) -> Result<Self> {
        if depth > max_depth {
            return Err(Error::LimitExceeded {
                what: "value_depth",
                limit: u64::from(max_depth),
            });
        }
        let type_idx = leb::uleb128(data, offset, "dex encoded_annotation.type_idx")?;
        let at = offset.saturating_add(type_idx.len);
        let size = leb::uleb128(data, at, "dex encoded_annotation.size")?;
        Ok(EncodedAnnotation {
            data: Blob(data),
            offset,
            type_idx: TypeIdx(type_idx.value),
            size: size.value,
            elements: at.saturating_add(size.len),
            depth,
            max_depth,
        })
    }

    /// Returns the offset of the annotation.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the annotation's type.
    pub fn type_idx(&self) -> TypeIdx {
        self.type_idx
    }

    /// Returns the declared number of elements.
    pub fn len(&self) -> u32 {
        self.size
    }

    /// Returns whether the annotation declares no element.
    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    /// Returns the elements.
    pub fn elements(&self) -> Elements<'a> {
        Elements {
            data: self.data,
            pos: self.elements,
            left: self.size,
            depth: self.depth,
            max_depth: self.max_depth,
            failed: false,
        }
    }

    /// Returns the value of the first element named by `name`.
    ///
    /// # Errors
    ///
    /// The first error met before the element.
    pub fn element(&self, name: StringIdx) -> Result<Option<EncodedValue<'a>>> {
        for e in self.elements() {
            let e = e?;
            if e.name == name {
                return Ok(Some(e.value));
            }
        }
        Ok(None)
    }

    /// Returns the offset just past the annotation, by reading every element.
    ///
    /// # Errors
    ///
    /// The first error of an element.
    pub fn end(&self) -> Result<usize> {
        let mut elements = self.elements();
        for e in elements.by_ref() {
            e?;
        }
        Ok(elements.pos)
    }
}

/// One `annotation_element`: a name and a value.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AnnotationElement<'a> {
    /// The element's name.
    pub name: StringIdx,
    /// The element's value.
    pub value: EncodedValue<'a>,
    /// Offset of the element.
    pub offset: usize,
}

/// The elements of an [`EncodedAnnotation`]. Fused after the first error.
#[derive(Debug, Clone)]
pub struct Elements<'a> {
    /// The data.
    data: Blob<&'a [u8]>,
    /// Offset of the next element.
    pos: usize,
    /// Elements left.
    left: u32,
    /// Nesting depth of the annotation.
    depth: u32,
    /// The deepest nesting allowed.
    max_depth: u32,
    /// Whether an error ended the stream.
    failed: bool,
}

impl<'a> Elements<'a> {
    /// Reads the element at the current position.
    fn read(&self) -> Result<(AnnotationElement<'a>, usize)> {
        let name = leb::uleb128(self.data.0, self.pos, "dex annotation_element.name_idx")?;
        let at = self.pos.saturating_add(name.len);
        let (value, next) = read_value(self.data.0, at, self.depth, self.max_depth)?;
        Ok((
            AnnotationElement {
                name: StringIdx(name.value),
                value,
                offset: self.pos,
            },
            next,
        ))
    }
}

impl<'a> Iterator for Elements<'a> {
    type Item = Result<AnnotationElement<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.left == 0 {
            return None;
        }
        self.left = self.left.saturating_sub(1);
        match self.read() {
            Ok((element, next)) => {
                self.pos = next;
                Some(Ok(element))
            }
            Err(e) => {
                self.failed = true;
                Some(Err(e))
            }
        }
    }
}

impl FusedIterator for Elements<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(bytes: &[u8]) -> Result<(EncodedValue<'_>, usize)> {
        read_value(bytes, 0, 0, 8)
    }

    #[test]
    fn numeric_values_extend_as_art_reads_them() {
        assert_eq!(one(&[0x00, 0xff]).unwrap(), (EncodedValue::Byte(-1), 2));
        assert_eq!(one(&[0x02, 0x80]).unwrap().0, EncodedValue::Short(-128));
        assert_eq!(
            one(&[0x22, 0x34, 0x12]).unwrap().0,
            EncodedValue::Short(0x1234)
        );
        assert_eq!(one(&[0x03, 0xff]).unwrap().0, EncodedValue::Char(0xff));
        assert_eq!(
            one(&[0x24, 0xff, 0x7f]).unwrap().0,
            EncodedValue::Int(0x7fff)
        );
        assert_eq!(one(&[0x04, 0xfe]).unwrap().0, EncodedValue::Int(-2));
        assert_eq!(
            one(&[0xe6, 1, 2, 3, 4, 5, 6, 7, 0x88]).unwrap().0,
            EncodedValue::Long(0x8807_0605_0403_0201_u64 as i64)
        );
        // 1.0f is 0x3f800000: stored as the high bytes only, zero-extended right.
        assert_eq!(
            one(&[0x30, 0x80, 0x3f]).unwrap().0,
            EncodedValue::Float(1.0)
        );
        // 2.0 is 0x4000000000000000.
        assert_eq!(one(&[0x11, 0x40]).unwrap().0, EncodedValue::Double(2.0));
    }

    #[test]
    fn index_null_and_boolean_values() {
        assert_eq!(
            one(&[0x37, 1, 2]).unwrap().0,
            EncodedValue::String(StringIdx(0x0201))
        );
        assert_eq!(one(&[0x18, 5]).unwrap().0, EncodedValue::Type(TypeIdx(5)));
        assert_eq!(one(&[0x19, 5]).unwrap().0, EncodedValue::Field(FieldIdx(5)));
        assert_eq!(
            one(&[0x1a, 5]).unwrap().0,
            EncodedValue::Method(MethodIdx(5))
        );
        assert_eq!(one(&[0x1b, 5]).unwrap().0, EncodedValue::Enum(FieldIdx(5)));
        assert_eq!(
            one(&[0x15, 5]).unwrap().0,
            EncodedValue::MethodType(ProtoIdx(5))
        );
        assert_eq!(
            one(&[0x16, 5]).unwrap().0,
            EncodedValue::MethodHandle(MethodHandleIdx(5))
        );
        assert_eq!(one(&[0x1e]).unwrap(), (EncodedValue::Null, 1));
        assert_eq!(one(&[0x3f]).unwrap(), (EncodedValue::Boolean(true), 1));
        assert_eq!(one(&[0x1f]).unwrap(), (EncodedValue::Boolean(false), 1));
    }

    #[test]
    fn verifier_ranges_and_truncation_are_errors() {
        assert!(matches!(one(&[0x20, 0, 0]), Err(Error::Malformed { .. })));
        assert!(matches!(one(&[0x05]), Err(Error::Malformed { .. })));
        assert!(matches!(one(&[0x3c, 0]), Err(Error::Malformed { .. })));
        assert!(matches!(
            one(&[0x84, 1, 2, 3, 4, 5]),
            Err(Error::Malformed { .. })
        ));
        assert!(matches!(one(&[0x24, 1]), Err(Error::Truncated { .. })));
        assert!(matches!(one(&[]), Err(Error::Truncated { .. })));
    }

    #[test]
    fn arrays_and_annotations_nest_lazily() {
        // array [ int 7, array [ null ], annotation type 3 { name 4: true } ], then a byte.
        let d = [
            0x1c, 3, 0x04, 7, 0x1c, 1, 0x1e, 0x1d, 3, 1, 4, 0x3f, 0x00, 9,
        ];
        let (v, end) = one(&d).unwrap();
        assert_eq!(end, 12);
        let EncodedValue::Array(a) = v else { panic!() };
        assert_eq!(a.len(), 3);
        let items: Vec<_> = a.iter().map(|v| v.unwrap()).collect();
        assert_eq!(items[0], EncodedValue::Int(7));
        let EncodedValue::Array(inner) = items[1] else {
            panic!()
        };
        assert_eq!(inner.iter().next().unwrap().unwrap(), EncodedValue::Null);
        let EncodedValue::Annotation(an) = items[2] else {
            panic!()
        };
        assert_eq!(an.type_idx(), TypeIdx(3));
        assert_eq!(
            an.element(StringIdx(4)).unwrap(),
            Some(EncodedValue::Boolean(true))
        );
        assert_eq!(an.element(StringIdx(5)).unwrap(), None);
        assert_eq!(read_value(&d, end, 0, 8).unwrap().0, EncodedValue::Byte(9));
    }

    #[test]
    fn nesting_is_bounded_by_the_caller() {
        let d = [0x1c, 1, 0x1c, 1, 0x1c, 1, 0x1e];
        assert!(read_value(&d, 0, 0, 3).is_ok());
        assert_eq!(
            read_value(&d, 0, 0, 2).unwrap_err(),
            Error::LimitExceeded {
                what: "value_depth",
                limit: 2
            }
        );
        let a = EncodedArray::parse(&d, 1, &Limits::NONE.with_value_depth(0)).unwrap();
        assert!(a.iter().next().unwrap().is_err());
    }

    #[test]
    fn streams_stop_after_an_error() {
        let d = [3, 0x05, 0x1e, 0x1e];
        let a = EncodedArray::parse(&d, 0, &Limits::NONE).unwrap();
        let mut it = a.iter();
        assert!(it.next().unwrap().is_err());
        assert!(it.next().is_none());
        assert!(a.end().is_err());
        let an = EncodedAnnotation::parse(&[1, 2, 0], 0, &Limits::NONE).unwrap();
        assert!(an.elements().next().unwrap().is_err());
    }
}
