//! The content digests the v2 and v3 signatures cover, computed as the
//! platform computes them.
//!
//! The contents are three sections: the bytes before the signing block,
//! the central directory up to the end record, and the end record (to the
//! end of the file) with its central directory offset replaced by the
//! block's offset.
//!
//! - Chunked SHA-256 and SHA-512: each section is cut into 1 MiB chunks;
//!   each chunk is digested after the byte `0xa5` and its `u32` length; the
//!   result is the digest of the byte `0x5a`, the `u32` chunk count and the
//!   chunk digests.
//! - Verity SHA-256: the sections, then zeros to a multiple of 4096, are
//!   cut into 4096-byte pages, each digested after an 8-byte zero salt; the
//!   digests, zero-padded to a multiple of 4096, are digested the same way,
//!   level by level, until a level fits in 4096 bytes, whose padded digest
//!   is the root. The declared value is the root and the `u64` size of the
//!   contents. The platform computes it only for a block that starts on a
//!   4096-byte boundary and is a multiple of 4096 long.
//!
//! Every digest is one streaming pass over the input; nothing is allocated.
//!
//! Source: `frameworks/base/core/java/android/util/apk/ApkSigningBlockUtils.java`
//! (`computeContentDigestsPer1MbChunk`, `parseVerityDigestAndVerifySourceLength`)
//! and `VerityBuilder.java` (`generateApkVerityTree`, `BufferedDigester`,
//! `calculateVerityLevelOffset`) at `android17-release`.

use sha2::{Digest as _, Sha256, Sha512};

use crate::{
    error::{Error, Result},
    sign::{block::SigningBlock, scheme::ContentDigestKind},
};

/// The size of a chunk of the chunked digests.
const CHUNK: usize = 1 << 20;

/// The size of a verity page.
const PAGE: usize = 4096;

/// The verity salt (`DEFAULT_SALT`).
const SALT: [u8; 8] = [0; 8];

/// The most verity levels (pages of 4096 bytes reach 2^64 bytes in fewer).
const MAX_LEVELS: usize = 16;

/// A computed digest of up to 64 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Digest {
    /// The bytes, of which the first `len` are the digest.
    bytes: [u8; 64],
    /// The length.
    len: usize,
}

impl Digest {
    /// Returns the digest `bytes` (its first 64 bytes at most).
    pub fn of(bytes: &[u8]) -> Self {
        let mut d = Digest {
            bytes: [0; 64],
            len: 0,
        };
        let n = bytes.len().min(64);
        if let (Some(dst), Some(src)) = (d.bytes.get_mut(..n), bytes.get(..n)) {
            dst.copy_from_slice(src);
        }
        d.len = n;
        d
    }

    /// Returns the digest's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }
}

/// The three sections of the contents, each a list of byte slices.
struct Sections<'a> {
    /// Before the block.
    before: &'a [u8],
    /// The central directory.
    cd: &'a [u8],
    /// The end record before its central directory offset.
    eocd_head: &'a [u8],
    /// The block's offset, in place of the central directory offset.
    offset: [u8; 4],
    /// The end record after its central directory offset.
    eocd_tail: &'a [u8],
}

impl<'a> Sections<'a> {
    /// Returns the sections of `data` around `block`.
    fn of(data: &'a [u8], block: &SigningBlock<'a>) -> Result<Self> {
        let end = block.end();
        let cd = block.cd_offset();
        let eocd = end.eocd_offset;
        let missing = |what| Error::OutOfBounds {
            what,
            offset: eocd as u64,
            limit: data.len() as u64,
        };
        let offset =
            u32::try_from(block.offset()).map_err(|_| missing("apk signing block offset"))?;
        Ok(Sections {
            before: data
                .get(..block.offset())
                .ok_or(missing("apk contents before the block"))?,
            cd: data.get(cd..eocd).ok_or(missing("apk central directory"))?,
            eocd_head: data
                .get(eocd..eocd.saturating_add(16))
                .ok_or(missing("apk end record"))?,
            offset: offset.to_le_bytes(),
            eocd_tail: data
                .get(eocd.saturating_add(20)..)
                .ok_or(missing("apk end record"))?,
        })
    }

    /// Returns the end record's pieces.
    fn eocd(&self) -> [&[u8]; 3] {
        [self.eocd_head, &self.offset, self.eocd_tail]
    }
}

/// Feeds the bytes from `start` to `start + len` of the section made of
/// `pieces` into `update`.
fn feed_range(pieces: &[&[u8]], start: usize, len: usize, update: &mut impl FnMut(&[u8])) {
    let mut skip = start;
    let mut left = len;
    for piece in pieces {
        if left == 0 {
            break;
        }
        if skip >= piece.len() {
            skip = skip.saturating_sub(piece.len());
            continue;
        }
        let take = left.min(piece.len().saturating_sub(skip));
        if let Some(part) = piece.get(skip..skip.saturating_add(take)) {
            update(part);
        }
        left = left.saturating_sub(take);
        skip = 0;
    }
}

/// Computes a chunked digest with hash `H`.
fn chunked<H: sha2::Digest>(sections: &Sections<'_>) -> Digest {
    let eocd = sections.eocd();
    let all: [&[&[u8]]; 3] = [&[sections.before], &[sections.cd], &eocd];
    let size = |s: &[&[u8]]| {
        s.iter()
            .map(|p| p.len())
            .fold(0_usize, usize::saturating_add)
    };
    let count = all
        .iter()
        .map(|s| size(s).div_ceil(CHUNK))
        .fold(0_usize, usize::saturating_add);
    let mut top = H::new();
    top.update([0x5a]);
    top.update(u32::try_from(count).unwrap_or(u32::MAX).to_le_bytes());
    for section in all {
        let total = size(section);
        let mut start = 0_usize;
        while start < total {
            let len = (total.saturating_sub(start)).min(CHUNK);
            let mut h = H::new();
            h.update([0xa5]);
            h.update(u32::try_from(len).unwrap_or(u32::MAX).to_le_bytes());
            feed_range(section, start, len, &mut |b| h.update(b));
            top.update(h.finalize());
            start = start.saturating_add(len);
        }
    }
    Digest::of(&top.finalize())
}

/// A salt of up to 32 bytes.
#[derive(Debug, Clone, Copy)]
struct Salt {
    /// The bytes, of which the first `len` are the salt.
    bytes: [u8; 32],
    /// The length.
    len: usize,
}

impl Salt {
    /// Returns `salt` as a salt, `None` if it is longer than 32 bytes.
    fn of(salt: &[u8]) -> Option<Self> {
        let mut s = Salt {
            bytes: [0; 32],
            len: salt.len(),
        };
        s.bytes.get_mut(..salt.len())?.copy_from_slice(salt);
        Some(s)
    }

    /// Returns the salt's bytes.
    fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }
}

/// One level of the verity tree: digests salted 4096-byte pages.
#[derive(Clone)]
struct PageHasher {
    /// The digest of the page in progress.
    hash: Sha256,
    /// Bytes of the page in progress.
    filled: usize,
    /// The salt each page's digest starts with.
    salt: Salt,
}

impl PageHasher {
    /// Returns a hasher at the start of a page.
    fn new(salt: Salt) -> Self {
        let mut hash = Sha256::new();
        hash.update(salt.as_bytes());
        PageHasher {
            hash,
            filled: 0,
            salt,
        }
    }

    /// Takes bytes up to the end of the page; returns how many it took and
    /// the page's digest if it completed one.
    fn take(&mut self, bytes: &[u8]) -> (usize, Option<[u8; 32]>) {
        let n = bytes.len().min(PAGE.saturating_sub(self.filled));
        self.hash.update(bytes.get(..n).unwrap_or(&[]));
        self.filled = self.filled.saturating_add(n);
        if self.filled < PAGE {
            return (n, None);
        }
        let done = core::mem::replace(self, PageHasher::new(self.salt));
        let mut out = [0; 32];
        out.copy_from_slice(&done.hash.finalize());
        (n, Some(out))
    }
}

/// The verity tree as a chain of page hashers: level 0 digests the
/// contents, level `k + 1` the digests of level `k`; the last one digests
/// the top level into the root.
struct Tree {
    /// The hashers, contents first, root last.
    levels: [Option<PageHasher>; MAX_LEVELS],
    /// The number of hashers in use.
    count: usize,
    /// The root, once computed.
    root: Option<[u8; 32]>,
}

impl Tree {
    /// Returns the tree for contents of `size` bytes with `salt`
    /// (`calculateVerityLevelOffset`: levels until one fits in a page,
    /// plus the root).
    fn new(size: u64, salt: Salt) -> Result<Self> {
        let mut levels = 0_usize;
        let mut level_input = size;
        loop {
            levels = levels.saturating_add(1);
            let digests = level_input.div_ceil(PAGE as u64).saturating_mul(32);
            if digests <= PAGE as u64 {
                break;
            }
            level_input = digests;
        }
        let count = levels.saturating_add(1);
        if count > MAX_LEVELS {
            return Err(Error::LimitExceeded {
                what: "verity levels",
                limit: MAX_LEVELS as u64,
            });
        }
        let mut tree = Tree {
            levels: Default::default(),
            count,
            root: None,
        };
        for slot in tree.levels.iter_mut().take(count) {
            *slot = Some(PageHasher::new(salt));
        }
        Ok(tree)
    }

    /// Feeds `bytes` into level `level`, carrying completed pages upwards.
    fn feed(&mut self, level: usize, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let Some(Some(hasher)) = self.levels.get_mut(level) else {
                return;
            };
            let (n, page) = hasher.take(bytes);
            bytes = bytes.get(n..).unwrap_or(&[]);
            if let Some(digest) = page {
                self.carry(level, digest);
            }
        }
    }

    /// Hands a page digest of level `level` to the level above, or keeps it
    /// as the root.
    fn carry(&mut self, level: usize, digest: [u8; 32]) {
        let above = level.saturating_add(1);
        if above >= self.count {
            self.root = Some(digest);
            return;
        }
        self.feed(above, &digest);
    }

    /// Pads each level to a page boundary, lowest first, and the top to one
    /// full page; returns the root.
    fn finish(mut self) -> [u8; 32] {
        const ZEROS: [u8; PAGE] = [0; PAGE];
        let last = self.count.saturating_sub(1);
        for level in 0..self.count {
            let filled = self
                .levels
                .get(level)
                .and_then(Option::as_ref)
                .map_or(0, |h| h.filled);
            let pad = if level == last && filled == 0 && self.root.is_none() {
                PAGE
            } else {
                PAGE.saturating_sub(filled) % PAGE
            };
            self.feed(level, ZEROS.get(..pad).unwrap_or(&[]));
        }
        self.root.unwrap_or([0; 32])
    }
}

/// Computes the verity digest: the root and the contents' size.
fn verity(sections: &Sections<'_>, block: &SigningBlock<'_>) -> Result<Digest> {
    let block_size = block.cd_offset().saturating_sub(block.offset());
    if !block.offset().is_multiple_of(PAGE) || !block_size.is_multiple_of(PAGE) {
        return Err(Error::Malformed {
            what: "apk signing block not on 4096-byte pages",
            offset: block.offset(),
        });
    }
    let eocd = sections.eocd();
    let pieces: [&[u8]; 5] = [sections.before, sections.cd, eocd[0], eocd[1], eocd[2]];
    let size = pieces
        .iter()
        .map(|p| p.len() as u64)
        .fold(0_u64, u64::saturating_add);
    let mut tree = Tree::new(
        size,
        Salt {
            bytes: [0; 32],
            len: SALT.len(),
        },
    )?;
    for p in pieces {
        tree.feed(0, p);
    }
    let root = tree.finish();
    let mut out = [0_u8; 40];
    let (r, s) = out.split_at_mut(32);
    r.copy_from_slice(&root);
    s.copy_from_slice(&size.to_le_bytes());
    Ok(Digest::of(&out))
}

/// Computes the fs-verity root of `data` with `salt` (at most 32 bytes):
/// the same tree over the whole file, as the v4 signature's root hash
/// (`generateFsVerityRootHash`).
///
/// # Errors
///
/// [`Error::LimitExceeded`] for a salt longer than 32 bytes.
pub fn fs_verity_root(data: &[u8], salt: &[u8]) -> Result<[u8; 32]> {
    let salt = Salt::of(salt).ok_or(Error::LimitExceeded {
        what: "fs-verity salt",
        limit: 32,
    })?;
    let mut tree = Tree::new(data.len() as u64, salt)?;
    tree.feed(0, data);
    Ok(tree.finish())
}

/// Computes the content digest of `kind` of the archive `data`, signed with
/// `block`.
///
/// # Errors
///
/// [`Error::OutOfBounds`] if the sections do not lie in `data`;
/// [`Error::Malformed`] for a verity digest of a block not on 4096-byte
/// pages (the platform cannot compute it either).
pub fn compute(data: &[u8], block: &SigningBlock<'_>, kind: ContentDigestKind) -> Result<Digest> {
    let sections = Sections::of(data, block)?;
    match kind {
        ContentDigestKind::ChunkedSha256 => Ok(chunked::<Sha256>(&sections)),
        ContentDigestKind::ChunkedSha512 => Ok(chunked::<Sha512>(&sections)),
        ContentDigestKind::VeritySha256 => verity(&sections, block),
    }
}

/// How a declared content digest compares with the computed one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestOutcome {
    /// The two are equal.
    Match,
    /// They differ.
    Mismatch {
        /// The computed digest.
        computed: Digest,
    },
    /// The digest cannot be computed (the error says why).
    Uncomputable(Error),
}

/// Compares the `declared` digest of `kind` with the one computed over
/// `data`.
pub fn check(
    data: &[u8],
    block: &SigningBlock<'_>,
    kind: ContentDigestKind,
    declared: &[u8],
) -> DigestOutcome {
    match compute(data, block, kind) {
        Err(e) => DigestOutcome::Uncomputable(e),
        Ok(d) if d.as_bytes() == declared => DigestOutcome::Match,
        Ok(computed) => DigestOutcome::Mismatch { computed },
    }
}

#[cfg(test)]
mod tests;
