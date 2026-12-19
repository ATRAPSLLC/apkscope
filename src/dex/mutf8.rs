//! DEX strings: `string_data_item` and Modified UTF-8.
//!
//! A `string_data_item` is a ULEB128 count of UTF-16 code units followed by
//! the string in Modified UTF-8 (MUTF-8) and a NUL byte. MUTF-8 is UTF-8 with
//! two changes: U+0000 is written `C0 80`, and a character outside the Basic
//! Multilingual Plane is written as its two UTF-16 surrogates, three bytes
//! each.
//!
//! Sources: `art/libdexfile/dex/utf-inl.h` (`GetUtf16FromUtf8`, how ART
//! decodes, leniently: it also takes a four-byte UTF-8 sequence as a surrogate
//! pair and checks no continuation bits) and `dex_file_verifier.cc`
//! (`CheckIntraStringDataItem`, what a valid string is: no four-byte forms, no
//! continuation byte as a lead, no overlong form except `C0 80`, exactly the
//! declared number of code units, then a NUL).
//!
//! The string is found by its NUL terminator, as ART finds it; the declared
//! length is a second value. [`DexStr::raw`] keeps the bytes, and
//! [`DexStr::chars`] yields the exact UTF-16 code units, unpaired surrogates
//! and embedded NULs included, so nothing ART can hold is lost.

use core::str::from_utf8;
use std::borrow::Cow;

use crate::{
    blob::Blob,
    error::{Error, Result},
    leb,
};

/// A string of a DEX file: the bytes of a `string_data_item`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DexStr<'a> {
    /// The declared number of UTF-16 code units.
    utf16_len: u32,
    /// Offset of the `string_data_item`.
    offset: usize,
    /// The characters after the declared length.
    characters: Mutf8<'a>,
}

/// The characters of a DEX string: MUTF-8 bytes from the first character to
/// the NUL, found as ART finds them, without the declared length before them.
///
/// What a reader holding only the offset of a string's characters reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Mutf8<'a> {
    /// The MUTF-8 bytes, without the NUL.
    bytes: Blob<&'a [u8]>,
    /// Offset of the first MUTF-8 byte.
    data_offset: usize,
    /// Whether a NUL ended the bytes (else they run to the end of the data).
    terminated: bool,
}

impl<'a> Mutf8<'a> {
    /// Returns the characters starting at `data_offset` in `data`, searching
    /// at most `max_bytes` bytes for the NUL.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfBounds`] if `data_offset` is at or past the end of
    /// `data`, where not even the NUL fits.
    pub fn parse(data: &'a [u8], data_offset: usize, max_bytes: usize) -> Result<Self> {
        let Some(rest) = data.get(data_offset..).filter(|rest| !rest.is_empty()) else {
            return Err(Error::OutOfBounds {
                what: "dex string characters",
                offset: data_offset as u64,
                limit: data.len() as u64,
            });
        };
        let rest = rest.get(..max_bytes).unwrap_or(rest);
        let (bytes, terminated) = match rest.iter().position(|&b| b == 0) {
            Some(end) => (rest.get(..end).unwrap_or(rest), true),
            None => (rest, false),
        };
        Ok(Mutf8 {
            bytes: Blob(bytes),
            data_offset,
            terminated,
        })
    }

    /// Returns the MUTF-8 bytes, without the NUL.
    pub fn raw(&self) -> &'a [u8] {
        self.bytes.0
    }

    /// Returns the number of UTF-16 code units the bytes decode to.
    pub fn utf16_len(&self) -> usize {
        self.chars().count()
    }

    /// Returns the offset of the first MUTF-8 byte.
    pub fn data_offset(&self) -> usize {
        self.data_offset
    }

    /// Returns whether a NUL byte ends the string.
    pub fn is_terminated(&self) -> bool {
        self.terminated
    }

    /// Returns the exact UTF-16 code units, decoded as ART decodes them.
    pub fn chars(&self) -> Utf16Units<'a> {
        Utf16Units {
            bytes: self.bytes,
            pending: None,
        }
    }

    /// Returns the string as Rust text, borrowed when the bytes are plain UTF-8.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if the code units hold an unpaired surrogate,
    /// which Rust text cannot hold (use [`Mutf8::chars`] or
    /// [`Mutf8::to_str_lossy`]).
    pub fn to_str(&self) -> Result<Cow<'a, str>> {
        if let Ok(s) = from_utf8(self.bytes.0) {
            return Ok(Cow::Borrowed(s));
        }
        char::decode_utf16(self.chars())
            .collect::<core::result::Result<String, _>>()
            .map(Cow::Owned)
            .map_err(|_| Error::Malformed {
                what: "dex string (unpaired surrogate)",
                offset: self.data_offset,
            })
    }

    /// Returns the string as Rust text, unpaired surrogates as U+FFFD.
    pub fn to_str_lossy(&self) -> Cow<'a, str> {
        if let Ok(s) = from_utf8(self.bytes.0) {
            return Cow::Borrowed(s);
        }
        Cow::Owned(
            char::decode_utf16(self.chars())
                .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect(),
        )
    }
}

impl<'a> DexStr<'a> {
    /// Returns the string whose `string_data_item` is at `offset` of `data`.
    ///
    /// The bytes run to the first NUL, searched for within the most bytes a
    /// valid string of the declared length can take (three per UTF-16 unit,
    /// and the NUL). ART's verifier rejects a string whose NUL is not there,
    /// so the bound changes nothing for a file Android loads; it keeps a
    /// hostile file from making every string a scan of the whole file.
    /// Without a NUL in that window the bytes run to its end and
    /// [`DexStr::is_terminated`] is `false`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if the length prefix does not fit;
    /// [`Error::OutOfBounds`] if `offset` is past the end of `data`.
    pub fn parse(data: &'a [u8], offset: usize) -> Result<Self> {
        Self::parse_bounded(data, offset, usize::MAX)
    }

    /// Returns the string at `offset` as [`DexStr::parse`] does, searching
    /// at most `max_bytes` bytes for the NUL as well.
    ///
    /// # Errors
    ///
    /// The errors of [`DexStr::parse`].
    pub fn parse_bounded(data: &'a [u8], offset: usize, max_bytes: usize) -> Result<Self> {
        if offset >= data.len() {
            return Err(Error::OutOfBounds {
                what: "dex string_data_item",
                offset: offset as u64,
                limit: data.len() as u64,
            });
        }
        let len = leb::uleb128(data, offset, "dex string_data_item.utf16_size")?;
        let data_offset = offset.saturating_add(len.len);
        let window = usize::try_from(len.value)
            .unwrap_or(usize::MAX)
            .saturating_mul(3)
            .saturating_add(1)
            .min(max_bytes);
        // Characters cut off by the end of the data run to it: none.
        let characters = Mutf8::parse(data, data_offset, window).unwrap_or(Mutf8 {
            bytes: Blob(&[]),
            data_offset,
            terminated: false,
        });
        Ok(DexStr {
            utf16_len: len.value,
            offset,
            characters,
        })
    }

    /// Returns a string over `bytes` for tests and for strings built by callers.
    #[cfg(test)]
    fn from_parts(utf16_len: u32, bytes: &'a [u8]) -> Self {
        DexStr {
            utf16_len,
            offset: 0,
            characters: Mutf8 {
                bytes: Blob(bytes),
                data_offset: 0,
                terminated: true,
            },
        }
    }

    /// Returns the MUTF-8 bytes, without the NUL.
    pub fn raw(&self) -> &'a [u8] {
        self.characters.raw()
    }

    /// Returns the characters after the declared length.
    pub fn characters(&self) -> Mutf8<'a> {
        self.characters
    }

    /// Returns the number of UTF-16 code units the file declares.
    pub fn declared_utf16_len(&self) -> u32 {
        self.utf16_len
    }

    /// Returns the number of UTF-16 code units the bytes decode to.
    pub fn utf16_len(&self) -> usize {
        self.characters.utf16_len()
    }

    /// Returns the offset of the `string_data_item`.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the offset of the first MUTF-8 byte.
    pub fn data_offset(&self) -> usize {
        self.characters.data_offset()
    }

    /// Returns whether a NUL byte ends the string.
    pub fn is_terminated(&self) -> bool {
        self.characters.is_terminated()
    }

    /// Returns the exact UTF-16 code units, decoded as ART decodes them.
    pub fn chars(&self) -> Utf16Units<'a> {
        self.characters.chars()
    }

    /// Returns the string as Rust text, borrowed when the bytes are plain UTF-8.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if the code units hold an unpaired surrogate,
    /// which Rust text cannot hold (use [`DexStr::chars`] or
    /// [`DexStr::to_str_lossy`]).
    pub fn to_str(&self) -> Result<Cow<'a, str>> {
        self.characters.to_str()
    }

    /// Returns the string as Rust text, unpaired surrogates as U+FFFD.
    pub fn to_str_lossy(&self) -> Cow<'a, str> {
        self.characters.to_str_lossy()
    }

    /// Checks the string against the rules of ART's verifier.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] at the offending byte for a lead byte ART rejects
    /// (`10xx`, `1111`), a bad continuation byte, an overlong form other
    /// than `C0 80`, a missing NUL, or a code unit count other than the
    /// declared one.
    pub fn check(&self) -> Result<()> {
        let Mutf8 {
            bytes,
            data_offset,
            terminated,
        } = self.characters;
        let bad = |at: usize, what: &'static str| Error::Malformed {
            what,
            offset: data_offset.saturating_add(at),
        };
        let b = |i: usize| bytes.0.get(i).copied();
        let mut i = 0_usize;
        let mut units = 0_u64;
        while let Some(one) = b(i) {
            let extra = match one >> 4 {
                0x0..=0x7 => 0,
                0xc | 0xd => 1,
                0xe => 2,
                _ => return Err(bad(i, "dex string (illegal lead byte)")),
            };
            let payload = match extra {
                0 => 0x7f,
                1 => 0x1f,
                _ => 0x0f,
            };
            let mut value = u32::from(one & payload);
            for k in 1..=extra {
                let at = i.saturating_add(k);
                let c = b(at).ok_or_else(|| bad(at, "dex string (truncated sequence)"))?;
                if c & 0xc0 != 0x80 {
                    return Err(bad(at, "dex string (illegal continuation byte)"));
                }
                value = (value << 6) | u32::from(c & 0x3f);
            }
            let overlong = match extra {
                1 => value != 0 && value < 0x80,
                2 => value < 0x800,
                _ => false,
            };
            if overlong {
                return Err(bad(i, "dex string (overlong form)"));
            }
            units = units.saturating_add(1);
            i = i.saturating_add(1).saturating_add(extra);
        }
        if !terminated {
            return Err(bad(i, "dex string (no NUL terminator)"));
        }
        if units != u64::from(self.utf16_len) {
            return Err(Error::Malformed {
                what: "dex string (length differs from utf16_size)",
                offset: self.offset,
            });
        }
        Ok(())
    }
}

/// The UTF-16 code units of a [`DexStr`], decoded as ART's
/// `GetUtf16FromUtf8` decodes them.
///
/// The decoder is ART's, not a validating one: it masks the payload bits
/// without checking continuation bits, takes a four-byte sequence as a
/// surrogate pair, and yields `C0 80` as U+0000. Where a sequence is cut off
/// by the end of the string, the missing bytes read as zero (ART would read
/// past the NUL), its units are yielded, and the iterator ends.
#[derive(Debug, Clone)]
pub struct Utf16Units<'a> {
    /// The bytes not decoded yet.
    bytes: Blob<&'a [u8]>,
    /// The trailing surrogate of a four-byte sequence, yielded next.
    pending: Option<u16>,
}

impl Iterator for Utf16Units<'_> {
    type Item = u16;

    fn next(&mut self) -> Option<u16> {
        if let Some(trail) = self.pending.take() {
            return Some(trail);
        }
        let (&one, rest) = self.bytes.0.split_first()?;
        let byte = |i: usize| rest.get(i).copied().unwrap_or(0);
        let one32 = u32::from(one);
        let (unit, used) = if one & 0x80 == 0 {
            (one32, 0)
        } else if one & 0x20 == 0 {
            (((one32 & 0x1f) << 6) | (u32::from(byte(0)) & 0x3f), 1)
        } else if one & 0x10 == 0 {
            (
                ((one32 & 0x0f) << 12)
                    | ((u32::from(byte(0)) & 0x3f) << 6)
                    | (u32::from(byte(1)) & 0x3f),
                2,
            )
        } else {
            let code_point = ((one32 & 0x0f) << 18)
                | ((u32::from(byte(0)) & 0x3f) << 12)
                | ((u32::from(byte(1)) & 0x3f) << 6)
                | (u32::from(byte(2)) & 0x3f);
            let lead = ((code_point >> 10).wrapping_add(0xd7c0)) & 0xffff;
            let trail = ((code_point & 0x03ff).wrapping_add(0xdc00)) & 0xffff;
            self.pending = u16::try_from(trail).ok();
            (lead, 3)
        };
        // A sequence cut off by the end reads its missing bytes as zero
        // (both surrogates of a four-byte form are still yielded); nothing
        // follows it.
        self.bytes.0 = rest.get(used..).unwrap_or(&[]);
        u16::try_from(unit).ok()
    }
}

impl core::iter::FusedIterator for Utf16Units<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    fn units(bytes: &[u8]) -> Vec<u16> {
        DexStr::from_parts(0, bytes).chars().collect()
    }

    #[test]
    fn parse_reads_length_bytes_and_terminator() {
        let d = [0xff, 0x03, b'a', b'b', b'c', 0, b'x'];
        let s = DexStr::parse(&d, 1).unwrap();
        assert_eq!(s.declared_utf16_len(), 3);
        assert_eq!(s.raw(), b"abc");
        assert_eq!(s.offset(), 1);
        assert_eq!(s.data_offset(), 2);
        assert!(s.is_terminated());
        assert_eq!(s.to_str().unwrap(), "abc");
        assert!(matches!(s.to_str().unwrap(), Cow::Borrowed(_)));
        assert!(s.check().is_ok());
        assert_eq!(s.utf16_len(), 3);
    }

    #[test]
    fn the_characters_read_alone_are_the_strings() {
        // Two items back to back: "a<U+0000>b" (C0 80 inside) and U+1F600 as
        // MUTF-8's surrogate pair, six bytes.
        let d = [
            0x03, b'a', 0xc0, 0x80, b'b', 0, 0x02, 0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80, 0,
        ];
        for item in [0, 6] {
            let whole = DexStr::parse(&d, item).unwrap();
            let alone = Mutf8::parse(&d, whole.data_offset(), usize::MAX).unwrap();
            assert_eq!(alone, whole.characters());
            assert_eq!(alone.to_str().unwrap(), whole.to_str().unwrap());
            assert!(alone.is_terminated());
        }
        assert_eq!(
            Mutf8::parse(&d, 1, usize::MAX).unwrap().to_str().unwrap(),
            "a\0b"
        );
        assert_eq!(
            Mutf8::parse(&d, 7, usize::MAX).unwrap().to_str().unwrap(),
            "\u{1f600}"
        );
        // Cut off: the bytes to the end, unterminated; past the end: refused.
        let cut = Mutf8::parse(&d, 7, 3).unwrap();
        assert!(!cut.is_terminated());
        assert_eq!(cut.raw(), &[0xed, 0xa0, 0xbd]);
        assert!(Mutf8::parse(&d, d.len(), usize::MAX).is_err());
    }

    #[test]
    fn the_nul_is_searched_only_where_a_valid_string_can_end() {
        // Declared one unit: at most three bytes and the NUL. The NUL after
        // five bytes is past the window.
        let d = [0x01, b'a', b'b', b'c', b'd', b'e', 0];
        let s = DexStr::parse(&d, 0).unwrap();
        assert!(!s.is_terminated());
        assert_eq!(s.raw(), b"abcd");
        let d = [0x02, b'a', b'b', 0];
        assert!(DexStr::parse(&d, 0).unwrap().is_terminated());
        // The caller's bound applies on top.
        let s = DexStr::parse_bounded(&d, 0, 1).unwrap();
        assert_eq!((s.raw(), s.is_terminated()), (&b"a"[..], false));
    }

    #[test]
    fn unterminated_string_runs_to_the_end() {
        let d = [0x02, b'h', b'i'];
        let s = DexStr::parse(&d, 0).unwrap();
        assert!(!s.is_terminated());
        assert_eq!(s.raw(), b"hi");
        assert_eq!(
            s.check(),
            Err(Error::Malformed {
                what: "dex string (no NUL terminator)",
                offset: 3
            })
        );
        assert!(DexStr::parse(&d, 3).is_err());
        assert!(DexStr::parse(&[0x80], 0).is_err());
    }

    #[test]
    fn mutf8_forms_decode_to_utf16() {
        // Embedded NUL as C0 80.
        assert_eq!(units(&[b'a', 0xc0, 0x80, b'b']), [0x61, 0, 0x62]);
        // Two and three byte forms.
        assert_eq!(units("é€".as_bytes()), [0xe9, 0x20ac]);
        // U+1F600 as two three-byte surrogates (MUTF-8).
        let s = [0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80];
        assert_eq!(units(&s), [0xd83d, 0xde00]);
        let d = DexStr::from_parts(2, &s);
        assert_eq!(d.to_str().unwrap(), "\u{1f600}");
        assert!(d.check().is_ok());
        // The same character as four-byte UTF-8: ART decodes it to the pair.
        assert_eq!(units("\u{1f600}".as_bytes()), [0xd83d, 0xde00]);
    }

    #[test]
    fn unpaired_surrogates_are_kept_and_replaced_only_for_display() {
        let s = [b'x', 0xed, 0xa0, 0xbd];
        let d = DexStr::from_parts(2, &s);
        assert_eq!(d.chars().collect::<Vec<_>>(), [0x78, 0xd83d]);
        assert!(d.to_str().is_err());
        assert_eq!(d.to_str_lossy(), "x\u{fffd}");
        assert!(d.check().is_ok());
    }

    #[test]
    fn check_applies_the_verifier_rules() {
        let err = |b: &[u8], n| DexStr::from_parts(n, b).check().unwrap_err().what();
        assert_eq!(err(&[0x80], 1), "dex string (illegal lead byte)");
        assert_eq!(
            err(&[0xf0, 0x9f, 0x98, 0x80], 2),
            "dex string (illegal lead byte)"
        );
        assert_eq!(
            err(&[0xc3, 0x29], 1),
            "dex string (illegal continuation byte)"
        );
        assert_eq!(err(&[0xc1, 0x81], 1), "dex string (overlong form)");
        assert_eq!(err(&[0xe0, 0x81, 0x81], 1), "dex string (overlong form)");
        assert_eq!(err(&[0xe2, 0x82], 1), "dex string (truncated sequence)");
        assert_eq!(err(b"ab", 3), "dex string (length differs from utf16_size)");
        assert!(DexStr::from_parts(1, &[0xc0, 0x80]).check().is_ok());
    }

    #[test]
    fn truncated_sequences_end_the_units() {
        assert_eq!(units(&[b'a', 0xe2, 0x82]), [0x61, 0x2080]);
        assert_eq!(units(&[0xf0, 0x9f]), [0xd83c, 0xdc00]);
        assert_eq!(
            DexStr::from_parts(0, &[0xff])
                .to_str_lossy()
                .chars()
                .count(),
            2
        );
    }
}
