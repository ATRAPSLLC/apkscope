//! LEB128 decoding as ART decodes it.
//!
//! Source: `art/libartbase/base/leb128.h`, `DecodeLeb128Helper` and the
//! `Decode*Leb128Checked` functions that call it.
//!
//! ART reads at most five bytes for a 32-bit value. It stops at the first byte
//! below `0x80`, or after the fifth byte whatever that byte holds: a fifth byte
//! with its continuation bit set ends the value all the same, and bits of the
//! fifth byte above bit 31 of the value are shifted out. A signed value read in
//! fewer than five bytes is sign-extended from its last payload bit. The only
//! failure is running out of input (the `Checked` variants return `false`).
//!
//! Android accepts those lossy encodings, so these functions do too and return
//! the value ART computes. [`Leb::lossy`] says whether the encoding carried
//! bits ART discarded, so an audit can report it.

use crate::error::{Error, Result};

/// The most bytes ART reads for a 32-bit LEB128 value (`(32 + 6) / 7`).
const MAX_BYTES: usize = 5;

/// A decoded LEB128 value and the bytes it took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Leb<T> {
    /// The value, as ART computes it.
    pub value: T,
    /// The number of bytes the encoding took (1 to 5).
    pub len: usize,
    /// Whether the encoding carried bits ART discards: a continuation bit on
    /// the fifth byte, or payload bits of the fifth byte beyond the 32 bits of
    /// the value.
    pub lossy: bool,
}

/// Reads the raw bytes of an encoding at `offset`: the 7-bit groups combined
/// into a `u32` the way ART combines them, and the byte count.
///
/// # Errors
///
/// [`Error::Truncated`] naming `what` if the input ends before the encoding.
fn raw(data: &[u8], offset: usize, what: &'static str) -> Result<(u32, usize, u8)> {
    let mut result: u32 = 0;
    let mut last: u8 = 0;
    let mut len = 0_usize;
    for index in 0..MAX_BYTES {
        let pos = offset.checked_add(index);
        let byte = pos
            .and_then(|p| data.get(p))
            .copied()
            .ok_or(Error::Truncated {
                what,
                offset,
                needed: index.saturating_add(1),
                available: data.len().saturating_sub(offset),
            })?;
        let shift = u32::try_from(index.saturating_mul(7)).unwrap_or(u32::MAX);
        result |= u32::from(byte & 0x7f).checked_shl(shift).unwrap_or(0);
        last = byte;
        len = index.saturating_add(1);
        if byte <= 0x7f {
            break;
        }
    }
    Ok((result, len, last))
}

/// Decodes an unsigned LEB128 value at `offset`.
///
/// # Errors
///
/// [`Error::Truncated`] naming `what` if the input ends before the encoding.
pub fn uleb128(data: &[u8], offset: usize, what: &'static str) -> Result<Leb<u32>> {
    let (value, len, last) = raw(data, offset, what)?;
    // The fifth byte holds bits 28 to 34; bits 32 and up (its bits 4 to 6) are
    // shifted out, and its continuation bit is ignored.
    let lossy = len == MAX_BYTES && last & 0xf0 != 0;
    Ok(Leb { value, len, lossy })
}

/// Decodes a signed LEB128 value at `offset`.
///
/// # Errors
///
/// [`Error::Truncated`] naming `what` if the input ends before the encoding.
pub fn sleb128(data: &[u8], offset: usize, what: &'static str) -> Result<Leb<i32>> {
    let (raw_value, len, last) = raw(data, offset, what)?;
    let mut lossy = false;
    let value = if len < MAX_BYTES {
        // Sign-extend from the last payload bit, as ART's shift pair does.
        let bits = u32::try_from(len.saturating_mul(7)).unwrap_or(32);
        let shift = 32_u32.saturating_sub(bits);
        (raw_value.checked_shl(shift).unwrap_or(0) as i32)
            .checked_shr(shift)
            .unwrap_or(0)
    } else {
        // Bits 4 to 6 of the fifth byte lie beyond bit 31; a clean encoding
        // repeats the sign (bit 3) in them, and has no continuation bit.
        let sign = (last >> 3) & 1;
        let upper = (last >> 4) & 0x7;
        lossy = last & 0x80 != 0 || upper != if sign == 1 { 0x7 } else { 0 };
        raw_value as i32
    };
    Ok(Leb { value, len, lossy })
}

/// Decodes an unsigned LEB128 value plus one at `offset`: the stored value
/// minus one, wrapping as ART's `DecodeUnsignedLeb128P1` does (so a stored 0
/// is -1, the "no index" value).
///
/// # Errors
///
/// [`Error::Truncated`] naming `what` if the input ends before the encoding.
pub fn uleb128p1(data: &[u8], offset: usize, what: &'static str) -> Result<Leb<i32>> {
    let leb = uleb128(data, offset, what)?;
    Ok(Leb {
        value: leb.value.wrapping_sub(1) as i32,
        len: leb.len,
        lossy: leb.lossy,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encodes `value` as unsigned LEB128 (test oracle, written from the
    /// format's definition, not from the decoder).
    fn encode_u(mut value: u32) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                out.push(byte);
                return out;
            }
            out.push(byte | 0x80);
        }
    }

    /// Encodes `value` as signed LEB128 (test oracle).
    fn encode_s(mut value: i32) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            let done = (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0);
            if done {
                out.push(byte);
                return out;
            }
            out.push(byte | 0x80);
        }
    }

    #[test]
    fn unsigned_known_vectors() {
        // Examples of the DEX format documentation (dex-format.html, LEB128).
        for (bytes, value) in [
            (&[0x00][..], 0_u32),
            (&[0x01][..], 1),
            (&[0x7f][..], 127),
            (&[0x80, 0x7f][..], 16256),
        ] {
            let leb = uleb128(bytes, 0, "u").unwrap();
            assert_eq!((leb.value, leb.len, leb.lossy), (value, bytes.len(), false));
        }
    }

    #[test]
    fn signed_known_vectors() {
        for (bytes, value) in [
            (&[0x00][..], 0_i32),
            (&[0x01][..], 1),
            (&[0x7f][..], -1),
            (&[0x80, 0x7f][..], -128),
        ] {
            let leb = sleb128(bytes, 0, "s").unwrap();
            assert_eq!((leb.value, leb.len, leb.lossy), (value, bytes.len(), false));
        }
    }

    #[test]
    fn p1_known_vectors() {
        for (bytes, value) in [
            (&[0x00][..], -1_i32),
            (&[0x01][..], 0),
            (&[0x7f][..], 126),
            (&[0x80, 0x7f][..], 16255),
        ] {
            assert_eq!(uleb128p1(bytes, 0, "p").unwrap().value, value);
        }
    }

    #[test]
    fn round_trips_at_every_length_boundary() {
        for v in [
            0_u32,
            1,
            0x7f,
            0x80,
            0x3fff,
            0x4000,
            0x1f_ffff,
            0x20_0000,
            0x0fff_ffff,
            0x1000_0000,
            u32::MAX,
        ] {
            let e = encode_u(v);
            let leb = uleb128(&e, 0, "u").unwrap();
            assert_eq!(
                (leb.value, leb.len, leb.lossy),
                (v, e.len(), false),
                "{v:#x}"
            );
        }
        for v in [
            0_i32,
            1,
            -1,
            63,
            64,
            -64,
            -65,
            8191,
            8192,
            -8192,
            -8193,
            i32::MAX,
            i32::MIN,
        ] {
            let e = encode_s(v);
            let leb = sleb128(&e, 0, "s").unwrap();
            assert_eq!((leb.value, leb.len, leb.lossy), (v, e.len(), false), "{v}");
        }
    }

    #[test]
    fn overlong_encodings_are_accepted() {
        // 1 padded to five bytes: ART reads it as 1.
        let leb = uleb128(&[0x81, 0x80, 0x80, 0x80, 0x00], 0, "u").unwrap();
        assert_eq!((leb.value, leb.len, leb.lossy), (1, 5, false));
        // -1 padded to three bytes.
        let leb = sleb128(&[0xff, 0xff, 0x7f], 0, "s").unwrap();
        assert_eq!((leb.value, leb.len, leb.lossy), (-1, 3, false));
    }

    #[test]
    fn fifth_byte_extra_bits_are_dropped_as_art_does() {
        // Fifth byte 0x7f: bits 32..34 set, shifted out.
        let leb = uleb128(&[0xff, 0xff, 0xff, 0xff, 0x7f], 0, "u").unwrap();
        assert_eq!((leb.value, leb.len, leb.lossy), (u32::MAX, 5, true));
        // Continuation bit on the fifth byte: ART stops there anyway.
        let d = [0x80, 0x80, 0x80, 0x80, 0x81, 0x05];
        let leb = uleb128(&d, 0, "u").unwrap();
        assert_eq!((leb.value, leb.len, leb.lossy), (0x1000_0000, 5, true));
        // Signed: fifth byte 0x0f is a clean -1 except for bits 4..6.
        let leb = sleb128(&[0xff, 0xff, 0xff, 0xff, 0x0f], 0, "s").unwrap();
        assert_eq!((leb.value, leb.lossy), (-1, true));
        let leb = sleb128(&[0xff, 0xff, 0xff, 0xff, 0x7f], 0, "s").unwrap();
        assert_eq!((leb.value, leb.lossy), (-1, false));
        let leb = sleb128(&[0x80, 0x80, 0x80, 0x80, 0x88], 0, "s").unwrap();
        assert_eq!((leb.value, leb.lossy), (i32::MIN, true));
    }

    #[test]
    fn truncation_is_an_error_at_the_start_offset() {
        assert_eq!(
            uleb128(&[0x00, 0x80, 0x80], 1, "u"),
            Err(Error::Truncated {
                what: "u",
                offset: 1,
                needed: 3,
                available: 2
            })
        );
        assert!(uleb128(&[], 0, "u").is_err());
        assert!(sleb128(&[0xff], 0, "s").is_err());
        assert!(uleb128p1(&[0x80], 0, "p").is_err());
        assert!(uleb128(&[0x00], usize::MAX, "u").is_err());
    }
}
