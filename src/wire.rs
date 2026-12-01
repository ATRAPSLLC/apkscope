//! The Protocol Buffers wire format: a message as a stream of fields.
//!
//! A field is a tag, a varint of the field number and the wire type
//! (`number << 3 | type`), then a value by type:
//!
//! | Type | Value |
//! |---|---|
//! | 0 | varint |
//! | 1 | 8 bytes, little endian |
//! | 2 | a varint length, then that many bytes |
//! | 3, 4 | the start and end of a group (no value) |
//! | 5 | 4 bytes, little endian |
//!
//! A varint is at most 10 bytes, seven bits each, low first; a tag is read
//! as a 32-bit varint (higher bits dropped) and field number 0 is refused.
//! Nested messages are read by the caller from a field's bytes
//! ([`Field::message`]), so nothing here recurses.
//!
//! Source: `src/google/protobuf/wire_format_lite.h` (`WireType`,
//! `kTagTypeBits`) and `java/core/src/main/java/com/google/protobuf/CodedInputStream.java`
//! (`readTag`, `readRawVarint64`) of protobuf v29.3.

use core::iter::FusedIterator;

use crate::{
    error::{Error, Result},
    reader::{u32_at, u64_at},
};

/// The most bytes of a varint (`MAX_VARINT_SIZE`).
const MAX_VARINT: usize = 10;

/// Reads a varint at `at` of `data`, which must end by `end`; returns the
/// value and the offset after it.
///
/// # Errors
///
/// [`Error::Truncated`] if it runs past `end`; [`Error::Malformed`] past
/// 10 bytes.
pub fn varint(data: &[u8], at: usize, end: usize) -> Result<(u64, usize)> {
    let mut value = 0_u64;
    for i in 0..MAX_VARINT {
        let pos = at.saturating_add(i);
        let Some(&b) = data.get(pos).filter(|_| pos < end) else {
            return Err(Error::Truncated {
                what: "protobuf varint",
                offset: at,
                needed: i.saturating_add(1),
                available: end.saturating_sub(at),
            });
        };
        let shift = u32::try_from(i.saturating_mul(7)).unwrap_or(63);
        value |= u64::from(b & 0x7f).checked_shl(shift).unwrap_or(0);
        if b & 0x80 == 0 {
            return Ok((value, pos.saturating_add(1)));
        }
    }
    Err(Error::Malformed {
        what: "protobuf varint longer than 10 bytes",
        offset: at,
    })
}

/// A field's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value<'a> {
    /// Wire type 0.
    Varint(u64),
    /// Wire type 1.
    Fixed64(u64),
    /// Wire type 2: the bytes and their offset.
    Bytes(&'a [u8], usize),
    /// Wire type 3.
    StartGroup,
    /// Wire type 4.
    EndGroup,
    /// Wire type 5.
    Fixed32(u32),
}

/// One field of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field<'a> {
    /// Offset of the tag.
    pub offset: usize,
    /// The field number.
    pub number: u32,
    /// The value.
    pub value: Value<'a>,
    /// The whole input.
    data: &'a [u8],
}

impl<'a> Field<'a> {
    /// Returns the value as an integer (varint or fixed).
    pub fn as_u64(&self) -> Option<u64> {
        match self.value {
            Value::Varint(v) | Value::Fixed64(v) => Some(v),
            Value::Fixed32(v) => Some(u64::from(v)),
            _ => None,
        }
    }

    /// Returns the bytes of a length-delimited value.
    pub fn as_bytes(&self) -> Option<&'a [u8]> {
        match self.value {
            Value::Bytes(b, _) => Some(b),
            _ => None,
        }
    }

    /// Returns a length-delimited value as UTF-8 text.
    pub fn as_str(&self) -> Option<&'a str> {
        core::str::from_utf8(self.as_bytes()?).ok()
    }

    /// Returns the fields of a length-delimited value read as a message.
    pub fn message(&self) -> Option<Fields<'a>> {
        match self.value {
            Value::Bytes(b, at) => Some(Fields::new(self.data, at, at.saturating_add(b.len()))),
            _ => None,
        }
    }
}

/// The fields of a message. Stream: a field that does not read ends it
/// with an error.
#[derive(Debug, Clone)]
pub struct Fields<'a> {
    /// The whole input.
    data: &'a [u8],
    /// Offset of the next field.
    at: usize,
    /// The end of the message.
    end: usize,
    /// Whether the walk has ended.
    done: bool,
}

impl<'a> Fields<'a> {
    /// Returns the fields of the message from `at` to `end` of `data`.
    pub fn new(data: &'a [u8], at: usize, end: usize) -> Self {
        Fields {
            data,
            at,
            end: end.min(data.len()),
            done: false,
        }
    }

    /// Returns the fields of the message `data`.
    pub fn of(data: &'a [u8]) -> Self {
        Fields::new(data, 0, data.len())
    }

    /// Reads one field at the current offset.
    fn field(&mut self) -> Result<Field<'a>> {
        let offset = self.at;
        let (tag, after) = varint(self.data, self.at, self.end)?;
        // A tag is a 32-bit varint; the higher bits are dropped.
        let tag = (tag & 0xffff_ffff) as u32;
        let number = tag >> 3;
        if number == 0 {
            return Err(Error::Malformed {
                what: "protobuf field number 0",
                offset,
            });
        }
        let (value, next) = match tag & 7 {
            0 => {
                let (v, n) = varint(self.data, after, self.end)?;
                (Value::Varint(v), n)
            }
            1 => {
                let next = after.saturating_add(8);
                let v = u64_at(self.data, after)
                    .filter(|_| next <= self.end)
                    .ok_or(Error::Truncated {
                        what: "protobuf fixed64",
                        offset: after,
                        needed: 8,
                        available: self.end.saturating_sub(after),
                    })?;
                (Value::Fixed64(v), next)
            }
            2 => {
                let (len, start) = varint(self.data, after, self.end)?;
                let left = self.end.saturating_sub(start);
                if len > left as u64 {
                    return Err(Error::OutOfBounds {
                        what: "protobuf length",
                        offset: len,
                        limit: left as u64,
                    });
                }
                let stop = start.saturating_add(len as usize);
                (
                    Value::Bytes(self.data.get(start..stop).unwrap_or(&[]), start),
                    stop,
                )
            }
            3 => (Value::StartGroup, after),
            4 => (Value::EndGroup, after),
            5 => {
                let next = after.saturating_add(4);
                let v = u32_at(self.data, after)
                    .filter(|_| next <= self.end)
                    .ok_or(Error::Truncated {
                        what: "protobuf fixed32",
                        offset: after,
                        needed: 4,
                        available: self.end.saturating_sub(after),
                    })?;
                (Value::Fixed32(v), next)
            }
            _ => {
                return Err(Error::Malformed {
                    what: "protobuf wire type",
                    offset,
                });
            }
        };
        self.at = next;
        Ok(Field {
            offset,
            number,
            value,
            data: self.data,
        })
    }
}

impl<'a> Iterator for Fields<'a> {
    type Item = Result<Field<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.at >= self.end {
            return None;
        }
        let f = self.field();
        if f.is_err() {
            self.done = true;
        }
        Some(f)
    }
}

impl FusedIterator for Fields<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_wire_type() {
        // 1: varint 300; 2: "hi"; 3: fixed64; 4: fixed32; 5: group start/end.
        let d = [
            0x08, 0xac, 0x02, 0x12, 0x02, b'h', b'i', 0x19, 1, 2, 3, 4, 5, 6, 7, 8, 0x25, 9, 0, 0,
            0, 0x2b, 0x2c,
        ];
        let f: Vec<_> = Fields::of(&d).map(|f| f.unwrap()).collect();
        assert_eq!(f.len(), 6);
        assert_eq!((f[0].number, f[0].as_u64()), (1, Some(300)));
        assert_eq!(
            (f[1].number, f[1].as_str(), f[1].value),
            (2, Some("hi"), Value::Bytes(b"hi", 5))
        );
        assert_eq!(f[2].as_u64(), Some(0x0807_0605_0403_0201));
        assert_eq!(f[3].as_u64(), Some(9));
        assert_eq!(
            (f[4].value, f[5].value, f[5].number),
            (Value::StartGroup, Value::EndGroup, 5)
        );
        assert_eq!(f[3].offset, 16);
    }

    #[test]
    fn nested_messages() {
        // 7: { 1: 5 }
        let d = [0x3a, 0x02, 0x08, 0x05];
        let outer = Fields::of(&d).next().unwrap().unwrap();
        let inner: Vec<_> = outer.message().unwrap().map(|f| f.unwrap()).collect();
        assert_eq!(
            (inner[0].number, inner[0].as_u64(), inner[0].offset),
            (1, Some(5), 2)
        );
    }

    #[test]
    fn hostile_messages() {
        // Field number 0, wire type 6, a varint of 11 bytes, a length past
        // the end, a cut fixed32: each ends the walk.
        for d in [
            &[0x00, 0x01][..],
            &[0x0e],
            &[0x0e, 1, 2, 3, 4],
            &[
                0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01,
            ],
            &[0x0a, 0x05, 1],
            &[0x0d, 1, 2],
            &[0x08],
        ] {
            let all: Vec<_> = Fields::of(d).collect();
            assert_eq!(all.len(), 1, "{d:?}");
            assert!(all[0].is_err(), "{d:?}");
        }
        // A 10-byte varint is read; the tag keeps 32 bits.
        let (v, n) = varint(
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01],
            0,
            10,
        )
        .unwrap();
        assert_eq!((v, n), (u64::MAX, 10));
        let d = [0x88, 0x80, 0x80, 0x80, 0x10, 0x01];
        assert_eq!(Fields::of(&d).next().unwrap().unwrap().number, 1);
    }
}
