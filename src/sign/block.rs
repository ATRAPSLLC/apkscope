//! The APK Signing Block: where the platform finds it, and its id-value
//! pairs.
//!
//! The platform finds the archive's end record by its own search
//! ([`find_end`]: the record must end the file, its comment length matching
//! the bytes after it), refuses a ZIP64 archive, requires the central
//! directory to end where the end record starts, and reads the block that
//! ends where the central directory starts:
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 8 | size of the block, excluding this field |
//! | 8 | size - 24 | id-value pairs |
//! | -24 | 8 | size of the block, as at offset 0 |
//! | -16 | 16 | magic, `APK Sig Block 42` |
//!
//! Each pair is a `u64` length (of the id and the value), a `u32` id and the
//! value. A block whose two sizes differ, or a ZIP64 archive, is still read
//! here; the platform finds no block in either ([`SigningBlock::fault`]).
//!
//! Source: `frameworks/base/core/java/android/util/apk/ApkSigningBlockUtils.java`
//! (`findSignature`, `getCentralDirOffset`, `findApkSigningBlock`,
//! `findApkSignatureSchemeBlock`) and `ZipUtils.java`
//! (`findZipEndOfCentralDirectoryRecord`,
//! `isZip64EndOfCentralDirectoryLocatorPresent`) at `android17-release`.

use core::iter::FusedIterator;

use crate::{
    blob::Blob,
    error::{Error, Result},
    reader::{u16_at, u32_at, u64_at},
};

/// The block's magic, `APK Sig Block 42`.
pub const MAGIC: [u8; 16] = *b"APK Sig Block 42";

/// The size of the end record without its comment.
const EOCD_SIZE: usize = 22;

/// The end record's signature.
const EOCD_SIGNATURE: u32 = 0x0605_4b50;

/// The ZIP64 end locator's signature, as the platform reads it (big
/// endian): `PK\x06\x07`.
const ZIP64_LOCATOR: [u8; 4] = *b"PK\x06\x07";

/// The size of the ZIP64 end locator.
const ZIP64_LOCATOR_SIZE: usize = 20;

/// The smallest central directory offset that leaves room for a block
/// (`APK_SIG_BLOCK_MIN_SIZE`).
const MIN_OFFSET: usize = 32;

/// The archive's end as the platform finds it for signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ZipEnd {
    /// Offset of the end record (which runs to the end of the file).
    pub eocd_offset: usize,
    /// The central directory offset it states.
    pub cd_offset: u32,
    /// The central directory size it states.
    pub cd_size: u32,
    /// Whether a ZIP64 end locator precedes it.
    pub zip64: bool,
}

/// Returns the archive's end as `ZipUtils` finds it: the end record whose
/// comment runs exactly to the end of `data`, trying an empty comment
/// first and then every length up to 65535, nearest the end first.
pub fn find_end(data: &[u8]) -> Option<ZipEnd> {
    let last = data.len().checked_sub(EOCD_SIZE)?;
    let longest = last.min(usize::from(u16::MAX));
    (0..=longest).find_map(|comment| {
        let at = last.checked_sub(comment)?;
        if u32_at(data, at)? != EOCD_SIGNATURE {
            return None;
        }
        if usize::from(u16_at(data, at.checked_add(20)?)?) != comment {
            return None;
        }
        let locator = at.checked_sub(ZIP64_LOCATOR_SIZE);
        let zip64 = locator
            .and_then(|l| data.get(l..l.checked_add(4)?))
            .is_some_and(|sig| sig == ZIP64_LOCATOR);
        Some(ZipEnd {
            eocd_offset: at,
            cd_size: u32_at(data, at.checked_add(12)?)?,
            cd_offset: u32_at(data, at.checked_add(16)?)?,
            zip64,
        })
    })
}

/// Why the platform finds no block where one is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BlockFault {
    /// The archive has a ZIP64 end locator ("ZIP64 APK not supported").
    Zip64,
    /// The central directory does not end where the end record starts.
    CentralDirectory,
    /// The size at the block's start differs from the one at its end.
    SizeMismatch {
        /// The size at the start.
        header: u64,
        /// The size at the end, by which the block is read here.
        footer: u64,
    },
}

/// An APK Signing Block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigningBlock<'a> {
    /// The whole input.
    data: Blob<&'a [u8]>,
    /// Offset of the block.
    offset: usize,
    /// The archive's end.
    end: ZipEnd,
    /// The size at the block's start.
    header_size: u64,
    /// The size at the block's end.
    footer_size: u64,
}

impl<'a> SigningBlock<'a> {
    /// Returns the block of the archive `data`, or `None` if the archive has
    /// no end record or no block magic before its central directory.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfBounds`] if the size at the block's end is below 24 or
    /// above `i32::MAX - 8`, or reaches before the start of the file (the
    /// platform finds no block either).
    pub fn find(data: &'a [u8]) -> Result<Option<Self>> {
        let Some(end) = find_end(data) else {
            return Ok(None);
        };
        let cd = end.cd_offset as usize;
        if cd < MIN_OFFSET || cd > data.len() {
            return Ok(None);
        }
        let magic_at = cd.saturating_sub(MAGIC.len());
        if data.get(magic_at..cd) != Some(&MAGIC[..]) {
            return Ok(None);
        }
        let footer_at = cd.saturating_sub(24);
        let footer_size = u64_at(data, footer_at).unwrap_or(0);
        let max = u64::from(i32::MAX.unsigned_abs()).saturating_sub(8);
        if footer_size < 24 || footer_size > max {
            return Err(Error::OutOfBounds {
                what: "apk signing block size",
                offset: footer_size,
                limit: max,
            });
        }
        let total = usize::try_from(footer_size.saturating_add(8)).unwrap_or(usize::MAX);
        let Some(offset) = cd.checked_sub(total) else {
            return Err(Error::OutOfBounds {
                what: "apk signing block offset",
                offset: footer_size.saturating_add(8),
                limit: cd as u64,
            });
        };
        let header_size = u64_at(data, offset).unwrap_or(0);
        Ok(Some(SigningBlock {
            data: Blob(data),
            offset,
            end,
            header_size,
            footer_size,
        }))
    }

    /// Returns the offset of the block.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the size at the block's end (excluding its own field), by
    /// which the block is read.
    pub fn size(&self) -> u64 {
        self.footer_size
    }

    /// Returns the size at the block's start.
    pub fn header_size(&self) -> u64 {
        self.header_size
    }

    /// Returns the archive's end.
    pub fn end(&self) -> ZipEnd {
        self.end
    }

    /// Returns the offset of the central directory, where the block ends.
    pub fn cd_offset(&self) -> usize {
        self.end.cd_offset as usize
    }

    /// Returns the block's bytes.
    pub fn bytes(&self) -> &'a [u8] {
        self.data
            .0
            .get(self.offset..self.cd_offset())
            .unwrap_or(&[])
    }

    /// Returns the first reason the platform finds no block here, in the
    /// order it checks, or `None` when it finds this one.
    pub fn fault(&self) -> Option<BlockFault> {
        if self.end.zip64 {
            return Some(BlockFault::Zip64);
        }
        let cd_end = u64::from(self.end.cd_offset).saturating_add(u64::from(self.end.cd_size));
        if self.cd_offset() > self.end.eocd_offset || cd_end != self.end.eocd_offset as u64 {
            return Some(BlockFault::CentralDirectory);
        }
        if self.header_size != self.footer_size {
            return Some(BlockFault::SizeMismatch {
                header: self.header_size,
                footer: self.footer_size,
            });
        }
        None
    }

    /// Returns the id-value pairs.
    pub fn pairs(&self) -> Pairs<'a> {
        Pairs {
            data: self.data,
            at: self.offset.saturating_add(8),
            end: self.cd_offset().saturating_sub(24),
            done: false,
        }
    }

    /// Returns the first pair with `id`, as the platform looks it up: a bad
    /// pair before it ends the search with its error.
    ///
    /// # Errors
    ///
    /// The error of the first bad pair before one with `id`.
    pub fn pair(&self, id: u32) -> Result<Option<Pair<'a>>> {
        for p in self.pairs() {
            let p = p?;
            if p.id == id {
                return Ok(Some(p));
            }
        }
        Ok(None)
    }
}

/// One id-value pair of the block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pair<'a> {
    /// Offset of the pair (of its length field).
    pub offset: usize,
    /// The id.
    pub id: u32,
    /// The value.
    pub value: &'a [u8],
}

impl Pair<'_> {
    /// Returns the offset of the value.
    pub fn value_offset(&self) -> usize {
        self.offset.saturating_add(12)
    }
}

/// The pairs of a block. Stream: a length that is too small, too large or
/// past the pairs' end ends it with an error, as the platform's walk does.
#[derive(Debug, Clone)]
pub struct Pairs<'a> {
    /// The whole input.
    data: Blob<&'a [u8]>,
    /// Offset of the next pair.
    at: usize,
    /// The end of the pairs.
    end: usize,
    /// Whether the walk has ended.
    done: bool,
}

impl<'a> Iterator for Pairs<'a> {
    type Item = Result<Pair<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.at >= self.end {
            return None;
        }
        self.done = true;
        let left = self.end.saturating_sub(self.at);
        if left < 8 {
            return Some(Err(Error::Truncated {
                what: "apk signing block pair length",
                offset: self.at,
                needed: 8,
                available: left,
            }));
        }
        let len = u64_at(self.data.0, self.at).unwrap_or(0);
        let rest = left.saturating_sub(8);
        if len < 4 || len > u64::from(i32::MAX.unsigned_abs()) || len > rest as u64 {
            return Some(Err(Error::OutOfBounds {
                what: "apk signing block pair length",
                offset: len,
                limit: rest as u64,
            }));
        }
        let len = len as usize;
        let id_at = self.at.saturating_add(8);
        let id = u32_at(self.data.0, id_at).unwrap_or(0);
        let value_at = id_at.saturating_add(4);
        let value_end = id_at.saturating_add(len);
        let value = self.data.0.get(value_at..value_end).unwrap_or(&[]);
        let pair = Pair {
            offset: self.at,
            id,
            value,
        };
        self.at = value_end;
        self.done = false;
        Some(Ok(pair))
    }
}

impl FusedIterator for Pairs<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    /// An archive: `prefix` bytes, a block of `pairs` (sizes as given), an
    /// empty central directory, the end record and `comment`.
    fn archive(
        prefix: usize,
        pairs: &[(u32, &[u8])],
        header: Option<u64>,
        comment: &[u8],
    ) -> Vec<u8> {
        let mut body = Vec::new();
        for (id, value) in pairs {
            body.extend_from_slice(&((value.len() + 4) as u64).to_le_bytes());
            body.extend_from_slice(&id.to_le_bytes());
            body.extend_from_slice(value);
        }
        let size = (body.len() + 24) as u64;
        let mut d = vec![0x11; prefix];
        d.extend_from_slice(&header.unwrap_or(size).to_le_bytes());
        d.extend(body);
        d.extend_from_slice(&size.to_le_bytes());
        d.extend_from_slice(&MAGIC);
        let cd = d.len() as u32;
        d.extend_from_slice(&EOCD_SIGNATURE.to_le_bytes());
        d.extend_from_slice(&[0; 8]);
        d.extend_from_slice(&0_u32.to_le_bytes());
        d.extend_from_slice(&cd.to_le_bytes());
        d.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        d.extend_from_slice(comment);
        d
    }

    #[test]
    fn finds_the_block_and_its_pairs() {
        let d = archive(40, &[(1, b"ab"), (0x7109_871a, b"v2")], None, b"");
        let b = SigningBlock::find(&d).unwrap().unwrap();
        assert_eq!(
            (b.offset(), b.size(), b.header_size(), b.fault()),
            (40, 24 + 14 + 14, 52, None)
        );
        assert_eq!(b.cd_offset(), d.len() - 22);
        let pairs: Vec<_> = b.pairs().map(|p| p.unwrap()).collect();
        assert_eq!(pairs.len(), 2);
        assert_eq!(
            (pairs[1].id, pairs[1].value, pairs[1].offset),
            (0x7109_871a, &b"v2"[..], 62)
        );
        assert_eq!(pairs[1].value_offset(), 74);
        assert_eq!(b.pair(0x7109_871a).unwrap().unwrap().value, b"v2");
        assert_eq!(b.pair(7).unwrap(), None);
        assert_eq!(b.bytes().len(), 60);
    }

    #[test]
    fn end_record_search_matches_the_comment() {
        // A comment ending in a fake end record with an empty comment: the
        // platform takes the fake one (it ends the file), whose central
        // directory offset 0 leaves no room for a block.
        let mut fake = EOCD_SIGNATURE.to_le_bytes().to_vec();
        fake.extend_from_slice(&[0; 18]);
        let d = archive(40, &[(1, b"x")], None, &fake);
        assert_eq!(find_end(&d).unwrap().eocd_offset, d.len() - 22);
        assert_eq!(SigningBlock::find(&d).unwrap(), None);
        // The same fake followed by three bytes: its comment length (0) does
        // not reach the end, so the real record, whose does, is found.
        fake.extend_from_slice(b"xyz");
        let d = archive(40, &[(1, b"x")], None, &fake);
        assert_eq!(find_end(&d).unwrap().eocd_offset, d.len() - 22 - fake.len());
        assert!(SigningBlock::find(&d).unwrap().is_some());
        assert_eq!(find_end(&[0; 21]), None);
        assert_eq!(find_end(&[0; 100]), None);
    }

    #[test]
    fn faults_the_platform_refuses() {
        // Sizes that differ.
        let d = archive(40, &[(1, b"x")], Some(99), b"");
        let b = SigningBlock::find(&d).unwrap().unwrap();
        assert_eq!(
            b.fault(),
            Some(BlockFault::SizeMismatch {
                header: 99,
                footer: 37
            })
        );
        assert_eq!(b.pairs().count(), 1);
        // A ZIP64 locator before the end record.
        let mut d = archive(40, &[(1, b"x")], None, b"");
        let eocd = d.len() - 22;
        d.splice(eocd..eocd, ZIP64_LOCATOR.iter().copied().chain([0; 16]));
        let at = d.len() - 22 + 16;
        let cd = (eocd as u32).to_le_bytes();
        d[at..at + 4].copy_from_slice(&cd);
        let b = SigningBlock::find(&d).unwrap().unwrap();
        assert_eq!(b.fault(), Some(BlockFault::Zip64));
        // A central directory size that does not reach the end record.
        let mut d = archive(40, &[(1, b"x")], None, b"");
        let at = d.len() - 22 + 12;
        d[at] = 5;
        assert_eq!(
            SigningBlock::find(&d).unwrap().unwrap().fault(),
            Some(BlockFault::CentralDirectory)
        );
        // No magic: no block.
        let mut d = archive(40, &[(1, b"x")], None, b"");
        let at = d.len() - 22 - 1;
        d[at] ^= 1;
        assert_eq!(SigningBlock::find(&d).unwrap(), None);
        // A size out of range, or reaching before the file.
        for size in [23_u64, 1 << 40, 1000] {
            let mut d = archive(40, &[(1, b"x")], None, b"");
            let at = d.len() - 22 - 24;
            d[at..at + 8].copy_from_slice(&size.to_le_bytes());
            assert!(SigningBlock::find(&d).is_err(), "{size}");
        }
    }

    #[test]
    fn bad_pairs_end_the_walk() {
        for (len, what) in [
            (3_u64, "too small"),
            (1 << 33, "too large"),
            (999, "past the end"),
        ] {
            let mut d = archive(40, &[(1, b"x"), (2, b"y")], None, b"");
            d[40 + 8..40 + 16].copy_from_slice(&len.to_le_bytes());
            let b = SigningBlock::find(&d).unwrap().unwrap();
            let all: Vec<_> = b.pairs().collect();
            assert_eq!(all.len(), 1, "{what}");
            assert!(all[0].is_err());
            assert!(b.pair(2).is_err());
        }
        // Fewer than 8 bytes left for a length.
        let mut d = archive(40, &[(1, b"x")], None, b"");
        // Grow the block by 4 bytes of tail.
        let size = 37_u64 + 4;
        d.splice(40 + 8 + 13..40 + 8 + 13, [0; 4]);
        d[40..48].copy_from_slice(&size.to_le_bytes());
        let foot = 40 + 8 + 13 + 4;
        d[foot..foot + 8].copy_from_slice(&size.to_le_bytes());
        let at = d.len() - 22 + 16;
        let cd = ((d.len() - 22) as u32).to_le_bytes();
        d[at..at + 4].copy_from_slice(&cd);
        let b = SigningBlock::find(&d).unwrap().unwrap();
        let all: Vec<_> = b.pairs().collect();
        assert_eq!(all.len(), 2);
        assert!(matches!(all[1], Err(Error::Truncated { .. })));
    }
}
