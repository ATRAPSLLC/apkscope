//! APK signatures: the APK Signing Block and the schemes it carries, JAR
//! signing, and v4 signature files.
//!
//! The crate parses every scheme and computes the digests the signatures
//! cover; it does not verify public-key signatures. For each signature it
//! gives the signed bytes, the algorithm id, the signature bytes and the
//! public key or certificate, so a verifier has every input it needs.
//!
//! - [`block`]: the APK Signing Block and its id-value pairs, found as the
//!   platform finds them.
//! - [`scheme`]: v2, v3, v3.1 and v3.2 signers; [`lineage`]: v3
//!   proof-of-rotation records.
//! - [`digest`]: the content digests (chunked SHA-256 and SHA-512, verity),
//!   computed in one streaming pass.
//! - [`stamp`]: the source stamp; [`v4`]: `.idsig` files; [`jar`]: JAR
//!   signing (v1).
//!
//! [`Signing`] ties them together for one archive.
//!
//! Source: `frameworks/base/core/java/android/util/apk/` at
//! `android17-release` (each module names its files), and the ids of the
//! source stamp v1 block and the verity padding block in `tools/apksig`
//! (`SourceStampConstants`, `ApkSigningBlockUtils`).

pub mod block;
pub mod digest;
pub mod jar;
pub mod lineage;
pub mod scheme;
pub mod stamp;
pub mod v4;

pub use self::{
    block::{BlockFault, Pair, Pairs, SigningBlock, ZipEnd, find_end},
    digest::{Digest, DigestOutcome},
    lineage::{Level, Levels, Lineage},
    scheme::{AlgBytes, ContentDigestKind, Scheme, SchemeBlock, Signer, Signers},
    stamp::{SourceStamp, StampScheme},
    v4::V4Signature,
};
use crate::{error::Result, platform::Platform};

/// The source stamp v1 block id (apksig's `V1_SOURCE_STAMP_BLOCK_ID`).
pub const STAMP_V1: u32 = 0x2b09_189e;
/// The verity padding block id (`VERITY_PADDING_BLOCK_ID`): zeros that
/// align the central directory to 4096 bytes.
pub const VERITY_PADDING: u32 = 0x4272_6577;

/// The pair ids this module reads or names.
const KNOWN: [u32; 7] = [
    scheme::V2,
    scheme::V3,
    scheme::V31,
    scheme::V32,
    stamp::STAMP_V2,
    STAMP_V1,
    VERITY_PADDING,
];

/// The signatures of one archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signing<'a> {
    /// The archive.
    data: &'a [u8],
    /// Its signing block.
    block: Option<SigningBlock<'a>>,
}

impl<'a> Signing<'a> {
    /// Finds the signing block of the archive `data`.
    ///
    /// # Errors
    ///
    /// The errors of [`SigningBlock::find`].
    pub fn find(data: &'a [u8]) -> Result<Self> {
        Ok(Signing {
            data,
            block: SigningBlock::find(data)?,
        })
    }

    /// Returns the archive.
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    /// Returns the signing block.
    pub fn block(&self) -> Option<SigningBlock<'a>> {
        self.block
    }

    /// Returns the block of `scheme`, looked up as the platform looks it up
    /// (a bad pair before it is an error).
    ///
    /// # Errors
    ///
    /// The error of a bad pair before it.
    pub fn scheme(&self, scheme: Scheme) -> Result<Option<SchemeBlock<'a>>> {
        let Some(block) = self.block else {
            return Ok(None);
        };
        Ok(block.pair(scheme.id())?.map(|p| {
            let at = p.value_offset();
            SchemeBlock::new(self.data, scheme, at, at.saturating_add(p.value.len()))
        }))
    }

    /// Returns the source stamp block.
    ///
    /// # Errors
    ///
    /// The error of a bad pair before it, or of the stamp's framing.
    pub fn stamp(&self) -> Result<Option<SourceStamp<'a>>> {
        let Some(block) = self.block else {
            return Ok(None);
        };
        match block.pair(stamp::STAMP_V2)? {
            None => Ok(None),
            Some(p) => {
                let at = p.value_offset();
                SourceStamp::parse(self.data, at, at.saturating_add(p.value.len())).map(Some)
            }
        }
    }

    /// Returns the pairs of ids this module does not read or name.
    pub fn other_pairs(&self) -> impl Iterator<Item = Result<Pair<'a>>> + use<'a> {
        self.block
            .map(|b| b.pairs())
            .into_iter()
            .flatten()
            .filter(|p| p.as_ref().map_or(true, |p| !KNOWN.contains(&p.id)))
    }

    /// Returns the schemes present, as a set of bits by [`Scheme::id`] order:
    /// bit 0 v2, 1 v3, 2 v3.1, 3 v3.2.
    ///
    /// # Errors
    ///
    /// The error of a bad pair.
    pub fn schemes(&self) -> Result<u8> {
        let mut bits = 0_u8;
        for (bit, s) in [Scheme::V2, Scheme::V3, Scheme::V31, Scheme::V32]
            .into_iter()
            .enumerate()
        {
            if self.scheme(s)?.is_some() {
                bits |= 1 << bit;
            }
        }
        Ok(bits)
    }

    /// Compares a signer's declared content digest with the computed one on
    /// release `platform` (`None` for an algorithm it does not know).
    pub fn check(&self, digest: &AlgBytes<'_>, platform: Platform) -> Option<DigestOutcome> {
        let block = self.block?;
        let kind = scheme::content_digest_of(digest.alg, platform)?;
        Some(digest::check(self.data, &block, kind, digest.bytes))
    }
}
