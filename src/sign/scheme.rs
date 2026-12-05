//! The signer blocks of APK Signature Schemes v2, v3, v3.1 and v3.2.
//!
//! Every length below is a `u32` (the platform reads it as a signed `int`
//! and refuses a negative one) prefixing the bytes it counts. A scheme
//! block is a length-prefixed list of signers. A v2 signer is
//!
//! | Field | Content |
//! |---|---|
//! | signed data | digests, certificates, additional attributes |
//! | signatures | records of a `u32` algorithm id and the signature |
//! | public key | `SubjectPublicKeyInfo` DER |
//!
//! and a v3 signer (v3.1 and v3.2 alike) adds a `u32` minimum and maximum
//! SDK after the signed data, and inside the signed data after the
//! certificates. Digests are records of a `u32` algorithm id and the
//! digest; certificates are X.509 DER; attributes are a `u32` id and its
//! value.
//!
//! Source: `frameworks/base/core/java/android/util/apk/ApkSignatureSchemeV2Verifier.java`
//! (`verifySigner`), `ApkSignatureSchemeV3Verifier.java` (`verifySigner`,
//! `verifyAdditionalAttributes`) and `ApkSigningBlockUtils.java`
//! (`getLengthPrefixedSlice`, the algorithm ids and
//! `compareSignatureAlgorithm`) at `android17-release`; the releases per
//! scheme and algorithm from the same directory at `android-7.0.0_r1` to
//! `android-16.0.0_r1` (none before 7).

use core::iter::FusedIterator;

use crate::{
    blob::Blob,
    error::{Error, Result},
    platform::Platform,
    reader::u32_at,
    sign::lineage::Lineage,
};

/// The v2 block id.
pub const V2: u32 = 0x7109_871a;
/// The v3 block id.
pub const V3: u32 = 0xf053_68c0;
/// The v3.1 block id.
pub const V31: u32 = 0x1b93_ad61;
/// The v3.2 block id (Android 17).
pub const V32: u32 = 0x70e1_c89f;

/// The stripping protection attribute of a v2 signer: the schemes the
/// signer also signed with.
pub const ATTR_STRIPPING_PROTECTION: u32 = 0xbeef_f00d;
/// The proof-of-rotation attribute of a v3 signer ([`Lineage`]).
pub const ATTR_PROOF_OF_ROTATION: u32 = 0x3ba0_6f8c;
/// The rotation minimum SDK attribute of a v3 signer.
pub const ATTR_ROTATION_MIN_SDK: u32 = 0x559f_8b02;
/// The attribute marking a v3 signer that targets a development release.
pub const ATTR_TARGETS_DEV_RELEASE: u32 = 0xc2a6_b3ba;
/// The hybrid signing minimum SDK attribute (Android 17).
pub const ATTR_HYBRID_MIN_SDK: u32 = 0xbf94_0529;
/// The hybrid signing maximum SDK attribute (Android 17).
pub const ATTR_HYBRID_MAX_SDK: u32 = 0x9f06_b79c;

/// A signature algorithm id and what it digests the contents with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ContentDigestKind {
    /// SHA-256 over 1 MiB chunks (`CONTENT_DIGEST_CHUNKED_SHA256`).
    ChunkedSha256,
    /// SHA-512 over 1 MiB chunks (`CONTENT_DIGEST_CHUNKED_SHA512`).
    ChunkedSha512,
    /// The SHA-256 verity tree root and the content size
    /// (`CONTENT_DIGEST_VERITY_CHUNKED_SHA256`).
    VeritySha256,
}

impl ContentDigestKind {
    /// Returns the platform's preference rank: SHA-256, then verity, then
    /// SHA-512 (`compareContentDigestAlgorithm`).
    fn rank(self) -> u8 {
        match self {
            ContentDigestKind::ChunkedSha256 => 0,
            ContentDigestKind::VeritySha256 => 1,
            ContentDigestKind::ChunkedSha512 => 2,
        }
    }
}

/// Returns the content digest signature algorithm `alg` covers on release
/// `platform`, `None` for an algorithm it does not support
/// (`isSupportedSignatureAlgorithm`, `getSignatureAlgorithmContentDigestAlgorithm`):
/// RSA (PSS and PKCS#1), ECDSA and DSA from Android 7, the verity variants
/// from 9, ML-DSA (`0x0501`) on 17, where the device must also enable
/// hybrid signing (counted here as supported).
pub fn content_digest_of(alg: u32, platform: Platform) -> Option<ContentDigestKind> {
    match alg {
        0x0101 | 0x0103 | 0x0201 | 0x0301 => Some(ContentDigestKind::ChunkedSha256),
        0x0102 | 0x0104 | 0x0202 => Some(ContentDigestKind::ChunkedSha512),
        0x0421 | 0x0423 | 0x0425 if platform.at_least(28) => Some(ContentDigestKind::VeritySha256),
        0x0501 if platform.at_least(37) => Some(ContentDigestKind::ChunkedSha512),
        _ => None,
    }
}

/// A scheme carried in the signing block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Scheme {
    /// APK Signature Scheme v2.
    V2,
    /// APK Signature Scheme v3.
    V3,
    /// APK Signature Scheme v3.1.
    V31,
    /// APK Signature Scheme v3.2.
    V32,
}

impl Scheme {
    /// Returns the scheme with block id `id`.
    pub fn of(id: u32) -> Option<Self> {
        match id {
            V2 => Some(Scheme::V2),
            V3 => Some(Scheme::V3),
            V31 => Some(Scheme::V31),
            V32 => Some(Scheme::V32),
            _ => None,
        }
    }

    /// Returns the block id.
    pub fn id(self) -> u32 {
        match self {
            Scheme::V2 => V2,
            Scheme::V3 => V3,
            Scheme::V31 => V31,
            Scheme::V32 => V32,
        }
    }

    /// Returns the first API level whose platform verifies the scheme:
    /// v2 from Android 7 (24), v3 from 9 (28), v3.1 from 13 (33), v3.2 on
    /// 17 (37).
    pub fn since(self) -> u32 {
        match self {
            Scheme::V2 => 24,
            Scheme::V3 => 28,
            Scheme::V31 => 33,
            Scheme::V32 => 37,
        }
    }

    /// Returns whether signers carry SDK bounds (v3 and later).
    pub fn has_sdk_bounds(self) -> bool {
        self != Scheme::V2
    }
}

/// Reads a length-prefixed slice at `at` of `data`, which must end by
/// `end` (`getLengthPrefixedSlice`).
fn lp(data: &[u8], at: usize, end: usize, what: &'static str) -> Result<(usize, usize)> {
    let left = end.saturating_sub(at);
    if left < 4 {
        return Err(Error::Truncated {
            what,
            offset: at,
            needed: 4,
            available: left,
        });
    }
    let len = u32_at(data, at).unwrap_or(0);
    let rest = left.saturating_sub(4);
    if len > i32::MAX.unsigned_abs() || len as usize > rest {
        return Err(Error::OutOfBounds {
            what,
            offset: u64::from(len),
            limit: rest as u64,
        });
    }
    Ok((at.saturating_add(4), len as usize))
}

/// A length-prefixed list. Stream: a bad length ends it with an error.
#[derive(Debug, Clone)]
pub struct Records<'a> {
    /// The whole input.
    data: Blob<&'a [u8]>,
    /// Offset of the next record's length.
    at: usize,
    /// The list's end.
    end: usize,
    /// What the records are.
    what: &'static str,
    /// Whether the walk has ended.
    done: bool,
}

impl<'a> Records<'a> {
    /// Returns the records from `at` to `end` of `data`.
    pub fn new(data: &'a [u8], at: usize, end: usize, what: &'static str) -> Self {
        Records {
            data: Blob(data),
            at,
            end,
            what,
            done: false,
        }
    }
}

/// One length-prefixed record: its bytes and their offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record<'a> {
    /// Offset of the bytes (after the length).
    pub offset: usize,
    /// The bytes.
    pub bytes: &'a [u8],
}

impl<'a> Iterator for Records<'a> {
    type Item = Result<Record<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.at >= self.end {
            return None;
        }
        match lp(self.data.0, self.at, self.end, self.what) {
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
            Ok((offset, len)) => {
                let end = offset.saturating_add(len);
                self.at = end;
                Some(Ok(Record {
                    offset,
                    bytes: self.data.0.get(offset..end).unwrap_or(&[]),
                }))
            }
        }
    }
}

impl FusedIterator for Records<'_> {}

/// A record of an algorithm id and bytes: a digest or a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlgBytes<'a> {
    /// Offset of the record.
    pub offset: usize,
    /// The signature algorithm id.
    pub alg: u32,
    /// The digest or signature.
    pub bytes: &'a [u8],
}

/// Reads an algorithm record (`u32` id, then length-prefixed bytes); the
/// platform refuses one shorter than 8 bytes.
fn alg_record<'a>(data: &'a [u8], r: Record<'a>, what: &'static str) -> Result<AlgBytes<'a>> {
    if r.bytes.len() < 8 {
        return Err(Error::Truncated {
            what,
            offset: r.offset,
            needed: 8,
            available: r.bytes.len(),
        });
    }
    let end = r.offset.saturating_add(r.bytes.len());
    let alg = u32_at(data, r.offset).unwrap_or(0);
    let (at, len) = lp(data, r.offset.saturating_add(4), end, what)?;
    Ok(AlgBytes {
        offset: r.offset,
        alg,
        bytes: data.get(at..at.saturating_add(len)).unwrap_or(&[]),
    })
}

/// A list of algorithm records. Stream of the records, each read on its
/// own: a bad record is an error for that record only; a bad length ends
/// the list.
#[derive(Debug, Clone)]
pub struct AlgRecords<'a> {
    /// The records.
    records: Records<'a>,
}

impl<'a> AlgRecords<'a> {
    /// Returns the algorithm records from `at` to `end` of `data`.
    pub fn new(data: &'a [u8], at: usize, end: usize, what: &'static str) -> Self {
        AlgRecords {
            records: Records::new(data, at, end, what),
        }
    }

    /// Returns the signature release `platform` verifies among these: of
    /// the supported algorithms, the one whose content digest it prefers
    /// (the first of equals), or `None` (`compareSignatureAlgorithm`, as a
    /// v2 or v3 signer and the source stamp choose theirs).
    ///
    /// # Errors
    ///
    /// The error of a record before the end (the platform refuses them).
    pub fn best(self, platform: Platform) -> Result<Option<AlgBytes<'a>>> {
        let mut best: Option<(AlgBytes<'a>, ContentDigestKind)> = None;
        for s in self {
            let s = s?;
            let Some(kind) = content_digest_of(s.alg, platform) else {
                continue;
            };
            if best.is_none_or(|(_, b)| kind.rank() > b.rank()) {
                best = Some((s, kind));
            }
        }
        Ok(best.map(|(s, _)| s))
    }
}

impl<'a> Iterator for AlgRecords<'a> {
    type Item = Result<AlgBytes<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        let data = self.records.data.0;
        let what = self.records.what;
        Some(self.records.next()?.and_then(|r| alg_record(data, r, what)))
    }
}

impl FusedIterator for AlgRecords<'_> {}

/// An additional attribute of a signer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignerAttribute<'a> {
    /// Offset of the record.
    pub offset: usize,
    /// The id.
    pub id: u32,
    /// The value.
    pub value: &'a [u8],
}

/// A scheme block: the value of a v2, v3, v3.1 or v3.2 pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemeBlock<'a> {
    /// The whole input.
    data: Blob<&'a [u8]>,
    /// The scheme.
    scheme: Scheme,
    /// Offset of the value.
    offset: usize,
    /// End of the value.
    end: usize,
}

impl<'a> SchemeBlock<'a> {
    /// Returns the scheme block whose value lies from `offset` to `end` of
    /// `data`.
    pub fn new(data: &'a [u8], scheme: Scheme, offset: usize, end: usize) -> Self {
        SchemeBlock {
            data: Blob(data),
            scheme,
            offset,
            end: end.min(data.len()),
        }
    }

    /// Returns the scheme.
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// Returns the offset of the value.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the signers.
    ///
    /// # Errors
    ///
    /// The error of the outer length prefix.
    pub fn signers(&self) -> Result<Signers<'a>> {
        let (at, len) = lp(
            self.data.0,
            self.offset,
            self.end,
            "apk signature scheme signers",
        )?;
        Ok(Signers {
            records: Records::new(
                self.data.0,
                at,
                at.saturating_add(len),
                "apk signature scheme signer",
            ),
            scheme: self.scheme,
        })
    }
}

/// The signers of a scheme block. Stream: a signer that does not read is an
/// error for that signer; a bad length ends the list.
#[derive(Debug, Clone)]
pub struct Signers<'a> {
    /// The signer records.
    records: Records<'a>,
    /// The scheme.
    scheme: Scheme,
}

impl<'a> Iterator for Signers<'a> {
    type Item = Result<Signer<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        let data = self.records.data.0;
        let scheme = self.scheme;
        Some(
            self.records
                .next()?
                .and_then(|r| Signer::parse(data, scheme, r)),
        )
    }
}

impl FusedIterator for Signers<'_> {}

/// A byte range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
struct Span {
    /// Offset of the first byte.
    at: usize,
    /// Length.
    len: usize,
}

impl Span {
    /// Returns the end.
    fn end(self) -> usize {
        self.at.saturating_add(self.len)
    }
}

/// A signer of a v2 or v3 scheme block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signer<'a> {
    /// The whole input.
    data: Blob<&'a [u8]>,
    /// The scheme.
    scheme: Scheme,
    /// Offset of the signer.
    offset: usize,
    /// The signed data.
    signed: Span,
    /// The digests list in the signed data.
    digests: Span,
    /// The certificates list.
    certificates: Span,
    /// The attributes list.
    attributes: Span,
    /// The SDK bounds in the signed data (v3).
    signed_sdk: Option<(u32, u32)>,
    /// The SDK bounds outside the signed data (v3).
    sdk: Option<(u32, u32)>,
    /// The signatures list.
    signatures: Span,
    /// The public key.
    public_key: Span,
}

impl<'a> Signer<'a> {
    /// Reads the signer in `r`.
    fn parse(data: &'a [u8], scheme: Scheme, r: Record<'a>) -> Result<Self> {
        let end = r.offset.saturating_add(r.bytes.len());
        let (sd_at, sd_len) = lp(data, r.offset, end, "apk signer signed data")?;
        let signed = Span {
            at: sd_at,
            len: sd_len,
        };
        let mut at = signed.end();
        let mut sdk = None;
        if scheme.has_sdk_bounds() {
            let min = u32_field(data, at, end, "apk signer min sdk")?;
            let max = u32_field(data, at.saturating_add(4), end, "apk signer max sdk")?;
            sdk = Some((min, max));
            at = at.saturating_add(8);
        }
        let (sig_at, sig_len) = lp(data, at, end, "apk signer signatures")?;
        let signatures = Span {
            at: sig_at,
            len: sig_len,
        };
        let (pk_at, pk_len) = lp(data, signatures.end(), end, "apk signer public key")?;
        let public_key = Span {
            at: pk_at,
            len: pk_len,
        };
        // The signed data's own lists.
        let sd_end = signed.end();
        let (d_at, d_len) = lp(data, signed.at, sd_end, "apk signer digests")?;
        let digests = Span {
            at: d_at,
            len: d_len,
        };
        let (c_at, c_len) = lp(data, digests.end(), sd_end, "apk signer certificates")?;
        let certificates = Span {
            at: c_at,
            len: c_len,
        };
        let mut at = certificates.end();
        let mut signed_sdk = None;
        if scheme.has_sdk_bounds() {
            let min = u32_field(data, at, sd_end, "apk signer signed min sdk")?;
            let max = u32_field(
                data,
                at.saturating_add(4),
                sd_end,
                "apk signer signed max sdk",
            )?;
            signed_sdk = Some((min, max));
            at = at.saturating_add(8);
        }
        let (a_at, a_len) = lp(data, at, sd_end, "apk signer attributes")?;
        Ok(Signer {
            data: Blob(data),
            scheme,
            offset: r.offset,
            signed,
            digests,
            certificates,
            attributes: Span {
                at: a_at,
                len: a_len,
            },
            signed_sdk,
            sdk,
            signatures,
            public_key,
        })
    }

    /// Returns the scheme.
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// Returns the offset of the signer.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the signed data: the bytes the signatures cover.
    pub fn signed_data(&self) -> &'a [u8] {
        self.data
            .0
            .get(self.signed.at..self.signed.end())
            .unwrap_or(&[])
    }

    /// Returns the offset of the signed data.
    pub fn signed_data_offset(&self) -> usize {
        self.signed.at
    }

    /// Returns the content digests, by signature algorithm.
    pub fn digests(&self) -> AlgRecords<'a> {
        AlgRecords {
            records: Records::new(
                self.data.0,
                self.digests.at,
                self.digests.end(),
                "apk signer digest",
            ),
        }
    }

    /// Returns the certificates, X.509 DER each, the signer's first.
    pub fn certificates(&self) -> Records<'a> {
        Records::new(
            self.data.0,
            self.certificates.at,
            self.certificates.end(),
            "apk signer certificate",
        )
    }

    /// Returns the additional attributes. A record shorter than its 4-byte
    /// id is an error for that record (the platform refuses it).
    pub fn attributes(&self) -> impl Iterator<Item = Result<SignerAttribute<'a>>> + use<'a> {
        let data = self.data.0;
        Records::new(
            data,
            self.attributes.at,
            self.attributes.end(),
            "apk signer attribute",
        )
        .map(move |r| {
            let r = r?;
            if r.bytes.len() < 4 {
                return Err(Error::Truncated {
                    what: "apk signer attribute id",
                    offset: r.offset,
                    needed: 4,
                    available: r.bytes.len(),
                });
            }
            Ok(SignerAttribute {
                offset: r.offset,
                id: u32_at(data, r.offset).unwrap_or(0),
                value: r.bytes.get(4..).unwrap_or(&[]),
            })
        })
    }

    /// Returns the first attribute with `id`.
    ///
    /// # Errors
    ///
    /// The error of a bad attribute before it.
    pub fn attribute(&self, id: u32) -> Result<Option<SignerAttribute<'a>>> {
        for a in self.attributes() {
            let a = a?;
            if a.id == id {
                return Ok(Some(a));
            }
        }
        Ok(None)
    }

    /// Returns the proof-of-rotation record ([`ATTR_PROOF_OF_ROTATION`]),
    /// if the signer has one.
    ///
    /// # Errors
    ///
    /// The error of a bad attribute before it, or of the record's version.
    pub fn lineage(&self) -> Result<Option<Lineage<'a>>> {
        let Some(a) = self.attribute(ATTR_PROOF_OF_ROTATION)? else {
            return Ok(None);
        };
        let at = a.offset.saturating_add(4);
        Lineage::new(self.data.0, at, at.saturating_add(a.value.len())).map(Some)
    }

    /// Returns the minimum and maximum SDK outside the signed data (v3).
    pub fn sdk(&self) -> Option<(u32, u32)> {
        self.sdk
    }

    /// Returns the minimum and maximum SDK inside the signed data (v3); the
    /// platform refuses a signer where they differ from [`Signer::sdk`].
    pub fn signed_sdk(&self) -> Option<(u32, u32)> {
        self.signed_sdk
    }

    /// Returns the signatures, by algorithm.
    pub fn signatures(&self) -> AlgRecords<'a> {
        AlgRecords {
            records: Records::new(
                self.data.0,
                self.signatures.at,
                self.signatures.end(),
                "apk signer signature",
            ),
        }
    }

    /// Returns the public key, `SubjectPublicKeyInfo` DER.
    pub fn public_key(&self) -> &'a [u8] {
        self.data
            .0
            .get(self.public_key.at..self.public_key.end())
            .unwrap_or(&[])
    }

    /// Returns the signature release `platform` verifies: of the supported
    /// algorithms, the one whose content digest it prefers (the first of
    /// equals), or `None`.
    ///
    /// # Errors
    ///
    /// The error of a signature record before the end (the platform refuses
    /// the signer).
    pub fn best_signature(&self, platform: Platform) -> Result<Option<AlgBytes<'a>>> {
        self.signatures().best(platform)
    }
}

/// Reads a `u32` at `at`, which must end by `end`.
fn u32_field(data: &[u8], at: usize, end: usize, what: &'static str) -> Result<u32> {
    let left = end.saturating_sub(at);
    if left < 4 {
        return Err(Error::Truncated {
            what,
            offset: at,
            needed: 4,
            available: left,
        });
    }
    Ok(u32_at(data, at).unwrap_or(0))
}

#[cfg(test)]
mod tests;
