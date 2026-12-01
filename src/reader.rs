//! Little-endian reads at an offset.
//!
//! [`bytes_at`] reads a range and fails with [`Error::Truncated`] when it does
//! not fit. The `*_at` functions return an `Option` for the accessors of fixed
//! views: a fixed view validates its whole range once in `parse`, so these
//! reads cannot fail on it, and the accessors turn the impossible `None` into
//! zero with `unwrap_or(0)`.
//!
//! # The contract the `*_at` functions rely on
//!
//! Turning a short read into zero is safe only because it never happens: every
//! fixed view validates its length when it is built and reads only within it.
//! A structure read through these functions without that validation reports
//! a short field as zero, which is indistinguishable from a real value.
//! A new view must therefore validate in `parse` and have a test that a short
//! input is rejected.

use crate::error::{Error, Result};

/// Returns the `N` bytes at `offset`, or `None` if they do not all lie in `data`.
#[inline]
pub fn array_at<const N: usize>(data: &[u8], offset: usize) -> Option<[u8; N]> {
    data.get(offset..)?.first_chunk::<N>().copied()
}

/// Returns the byte at `offset`.
#[inline]
pub fn u8_at(data: &[u8], offset: usize) -> Option<u8> {
    data.get(offset).copied()
}

/// Returns the little-endian `u16` at `offset`.
#[inline]
pub fn u16_at(data: &[u8], offset: usize) -> Option<u16> {
    array_at(data, offset).map(u16::from_le_bytes)
}

/// Returns the little-endian `u32` at `offset`.
#[inline]
pub fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    array_at(data, offset).map(u32::from_le_bytes)
}

/// Returns the little-endian `u64` at `offset`.
#[inline]
pub fn u64_at(data: &[u8], offset: usize) -> Option<u64> {
    array_at(data, offset).map(u64::from_le_bytes)
}

/// Returns the `len` bytes at `offset` of `data`.
///
/// # Errors
///
/// [`Error::Truncated`] naming `what` if the range does not lie in `data`.
#[inline]
pub fn bytes_at<'a>(
    data: &'a [u8],
    offset: usize,
    len: usize,
    what: &'static str,
) -> Result<&'a [u8]> {
    offset
        .checked_add(len)
        .and_then(|end| data.get(offset..end))
        .ok_or(Error::Truncated {
            what,
            offset,
            needed: len,
            available: data.len().saturating_sub(offset),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn at_functions_read_little_endian_and_refuse_short_reads() {
        let d = [1, 2, 3, 4, 5, 6, 7, 8, 9];
        assert_eq!(u8_at(&d, 8), Some(9));
        assert_eq!(u8_at(&d, 9), None);
        assert_eq!(u16_at(&d, 0), Some(0x0201));
        assert_eq!(u16_at(&d, 8), None);
        assert_eq!(u32_at(&d, 5), Some(0x0908_0706));
        assert_eq!(u32_at(&d, 6), None);
        assert_eq!(u64_at(&d, 1), Some(0x0908_0706_0504_0302));
        assert_eq!(u64_at(&d, 2), None);
        assert_eq!(u32_at(&d, usize::MAX), None);
        assert_eq!(array_at::<0>(&d, 9), Some([]));
        assert_eq!(array_at::<0>(&d, 10), None);
    }

    #[test]
    fn bytes_at_checks_the_whole_range() {
        let d = [0_u8; 4];
        assert_eq!(bytes_at(&d, 1, 3, "x").unwrap().len(), 3);
        assert_eq!(bytes_at(&d, 4, 0, "x").unwrap().len(), 0);
        assert_eq!(
            bytes_at(&d, 2, 3, "x"),
            Err(Error::Truncated {
                what: "x",
                offset: 2,
                needed: 3,
                available: 2
            })
        );
        assert!(bytes_at(&d, usize::MAX, 2, "x").is_err());
        assert_eq!(
            bytes_at(&d, 9, 1, "x"),
            Err(Error::Truncated {
                what: "x",
                offset: 9,
                needed: 1,
                available: 0
            })
        );
    }
}
