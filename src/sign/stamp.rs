//! The source stamp (v2): a certificate that signs the content digests of
//! each signature scheme.
//!
//! The platform reads a stamp only when the archive holds the entry
//! `stamp-cert-sha256`, the SHA-256 of the stamp's certificate. The block
//! value is length-prefixed and holds:
//!
//! | Field | Content |
//! |---|---|
//! | certificate | X.509 DER |
//! | signed schemes | records of a `u32` scheme id (1 JAR, 2 v2, 3 v3) and that scheme's signatures |
//! | attributes (optional) | a length-prefixed list of `u32` id and value records |
//! | attribute signatures (optional) | signatures over the attributes' bytes |
//!
//! A scheme's signatures cover its content digests, sorted by content
//! digest id, each written as `u32` `8 + length`, `u32` id, `u32` length and
//! the digest ([`write_signed_digests`]). For the JAR scheme the one digest
//! is the SHA-256 of `META-INF/MANIFEST.MF` (id 4); for v2 and v3 they are
//! the digests the scheme's signers declare (a later signer's replacing an
//! earlier one's of the same kind).
//!
//! Source: `frameworks/base/core/java/android/util/apk/SourceStampVerifier.java`
//! (`verify`, `getSignatureSchemeApkContentDigests`, `encodeApkContentDigests`,
//! `verifySourceStampAttributes`) at `android17-release`.

use core::iter::FusedIterator;

use crate::{
    error::{Error, Result},
    platform::Platform,
    reader::u32_at,
    sign::{
        lineage::Lineage,
        scheme::{
            AlgRecords, ContentDigestKind, Record, Records, SchemeBlock, SignerAttribute,
            content_digest_of,
        },
    },
};

/// The source stamp v2 block id.
pub const STAMP_V2: u32 = 0x6dff_800d;
/// The stamp's proof-of-rotation attribute.
pub const ATTR_STAMP_PROOF_OF_ROTATION: u32 = 0x9d63_03f7;
/// The archive entry holding the SHA-256 of the stamp's certificate.
pub const STAMP_CERT_ENTRY: &str = "stamp-cert-sha256";
/// The stamp's scheme id for JAR signing.
pub const STAMP_SCHEME_JAR: u32 = 1;
/// The stamp's scheme id for v2.
pub const STAMP_SCHEME_V2: u32 = 2;
/// The stamp's scheme id for v3.
pub const STAMP_SCHEME_V3: u32 = 3;
/// The content digest id of the JAR scheme's manifest digest
/// (`CONTENT_DIGEST_SHA256`).
pub const CONTENT_DIGEST_SHA256: u32 = 4;

/// Returns the platform's id of content digest `kind`.
pub fn content_digest_id(kind: ContentDigestKind) -> u32 {
    match kind {
        ContentDigestKind::ChunkedSha256 => 1,
        ContentDigestKind::ChunkedSha512 => 2,
        ContentDigestKind::VeritySha256 => 3,
    }
}

/// A source stamp block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceStamp<'a> {
    /// The whole input.
    data: &'a [u8],
    /// The certificate.
    certificate: Record<'a>,
    /// The signed schemes list.
    schemes: Record<'a>,
    /// The attributes and their signatures.
    attributes: Option<(Record<'a>, Record<'a>)>,
}

impl<'a> SourceStamp<'a> {
    /// Reads the stamp block whose value lies from `offset` to `end` of
    /// `data`.
    ///
    /// # Errors
    ///
    /// The error of a length prefix that does not fit.
    pub fn parse(data: &'a [u8], offset: usize, end: usize) -> Result<Self> {
        let end = end.min(data.len());
        let outer = Records::new(data, offset, end, "source stamp block")
            .next()
            .unwrap_or(Err(Error::Truncated {
                what: "source stamp block",
                offset,
                needed: 4,
                available: end.saturating_sub(offset),
            }))?;
        let inner_end = outer.offset.saturating_add(outer.bytes.len());
        let mut fields = Records::new(data, outer.offset, inner_end, "source stamp field");
        let missing = |at: usize| Error::Truncated {
            what: "source stamp field",
            offset: at,
            needed: 4,
            available: 0,
        };
        let certificate = fields.next().unwrap_or(Err(missing(outer.offset)))?;
        let schemes = fields.next().unwrap_or(Err(missing(outer.offset)))?;
        let attributes = match fields.next() {
            None => None,
            Some(attrs) => {
                let attrs = attrs?;
                let sigs = fields.next().unwrap_or(Err(missing(attrs.offset)))?;
                Some((attrs, sigs))
            }
        };
        Ok(SourceStamp {
            data,
            certificate,
            schemes,
            attributes,
        })
    }

    /// Returns the stamp's certificate, X.509 DER.
    pub fn certificate(&self) -> &'a [u8] {
        self.certificate.bytes
    }

    /// Returns the signed schemes.
    pub fn schemes(&self) -> StampSchemes<'a> {
        StampSchemes {
            data: self.data,
            records: Records::new(
                self.data,
                self.schemes.offset,
                self.schemes.offset.saturating_add(self.schemes.bytes.len()),
                "source stamp scheme",
            ),
        }
    }

    /// Returns the attributes' bytes, which the attribute signatures cover.
    pub fn attributes_data(&self) -> Option<&'a [u8]> {
        self.attributes.map(|(a, _)| a.bytes)
    }

    /// Returns the signatures over the attributes.
    pub fn attribute_signatures(&self) -> Option<AlgRecords<'a>> {
        self.attributes.map(|(_, s)| {
            AlgRecords::new(
                self.data,
                s.offset,
                s.offset.saturating_add(s.bytes.len()),
                "source stamp signature",
            )
        })
    }

    /// Returns the attributes.
    ///
    /// # Errors
    ///
    /// The error of the list's length prefix.
    pub fn attributes(
        &self,
    ) -> Result<impl Iterator<Item = Result<SignerAttribute<'a>>> + use<'a>> {
        let data = self.data;
        let (start, end) = match self.attributes {
            None => (0, 0),
            Some((a, _)) => {
                let list = Records::new(
                    data,
                    a.offset,
                    a.offset.saturating_add(a.bytes.len()),
                    "source stamp attributes",
                )
                .next()
                .transpose()?;
                list.map_or((0, 0), |l| {
                    (l.offset, l.offset.saturating_add(l.bytes.len()))
                })
            }
        };
        Ok(
            Records::new(data, start, end, "source stamp attribute").map(move |r| {
                let r = r?;
                if r.bytes.len() < 4 {
                    return Err(Error::Truncated {
                        what: "source stamp attribute id",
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
            }),
        )
    }

    /// Returns the stamp's proof-of-rotation record, if it has one.
    ///
    /// # Errors
    ///
    /// The error of a bad attribute before it, or of the record's version.
    pub fn lineage(&self) -> Result<Option<Lineage<'a>>> {
        for a in self.attributes()? {
            let a = a?;
            if a.id == ATTR_STAMP_PROOF_OF_ROTATION {
                let at = a.offset.saturating_add(4);
                return Lineage::new(self.data, at, at.saturating_add(a.value.len())).map(Some);
            }
        }
        Ok(None)
    }
}

/// The signatures of one scheme in a stamp.
#[derive(Debug, Clone)]
pub struct StampScheme<'a> {
    /// The scheme id ([`STAMP_SCHEME_JAR`], [`STAMP_SCHEME_V2`], [`STAMP_SCHEME_V3`]).
    pub id: u32,
    /// The signatures over the scheme's digests.
    pub signatures: AlgRecords<'a>,
}

/// The signed schemes of a stamp. Stream: a bad length ends it.
#[derive(Debug, Clone)]
pub struct StampSchemes<'a> {
    /// The whole input.
    data: &'a [u8],
    /// The scheme records.
    records: Records<'a>,
}

impl<'a> Iterator for StampSchemes<'a> {
    type Item = Result<StampScheme<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        let data = self.data;
        Some(self.records.next()?.and_then(|r| {
            if r.bytes.len() < 4 {
                return Err(Error::Truncated {
                    what: "source stamp scheme id",
                    offset: r.offset,
                    needed: 4,
                    available: r.bytes.len(),
                });
            }
            let end = r.offset.saturating_add(r.bytes.len());
            let sigs = Records::new(
                data,
                r.offset.saturating_add(4),
                end,
                "source stamp signatures",
            )
            .next()
            .unwrap_or(Err(Error::Truncated {
                what: "source stamp signatures",
                offset: r.offset.saturating_add(4),
                needed: 4,
                available: 0,
            }))?;
            Ok(StampScheme {
                id: u32_at(data, r.offset).unwrap_or(0),
                signatures: AlgRecords::new(
                    data,
                    sigs.offset,
                    sigs.offset.saturating_add(sigs.bytes.len()),
                    "source stamp signature",
                ),
            })
        }))
    }
}

impl FusedIterator for StampSchemes<'_> {}

/// Returns the content digests a stamp signs for a v2 or v3 scheme block,
/// by content digest id 1 to 3: every signer's, a later one's replacing an
/// earlier one's (`getApkContentDigestsFromSignatureBlock`).
///
/// # Errors
///
/// The error of a signer or digest that does not read; [`Error::Unsupported`]
/// for a digest of an algorithm `platform` does not know.
pub fn scheme_digests<'a>(
    block: &SchemeBlock<'a>,
    platform: Platform,
) -> Result<[Option<&'a [u8]>; 3]> {
    let mut out = [None; 3];
    for signer in block.signers()? {
        for d in signer?.digests() {
            let d = d?;
            let kind = content_digest_of(d.alg, platform).ok_or(Error::Unsupported {
                what: "apk signature algorithm",
                value: u64::from(d.alg),
            })?;
            let slot = usize::try_from(content_digest_id(kind).saturating_sub(1)).unwrap_or(0);
            if let Some(s) = out.get_mut(slot) {
                *s = Some(d.bytes);
            }
        }
    }
    Ok(out)
}

/// Feeds into `sink` the bytes a stamp signs for content digests `digests`
/// (pairs of content digest id and digest, in any order): sorted by id,
/// each as `u32` `8 + length`, `u32` id, `u32` length and the digest
/// (`encodeApkContentDigests`).
pub fn write_signed_digests(digests: &[(u32, &[u8])], sink: &mut impl FnMut(&[u8])) {
    let mut last: Option<u32> = None;
    loop {
        let next = digests
            .iter()
            .filter(|(id, _)| last.is_none_or(|l| *id > l))
            .min_by_key(|(id, _)| *id);
        let Some(&(id, bytes)) = next else {
            return;
        };
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        sink(&len.saturating_add(8).to_le_bytes());
        sink(&id.to_le_bytes());
        sink(&len.to_le_bytes());
        sink(bytes);
        last = Some(id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lp(bytes: &[u8]) -> Vec<u8> {
        let mut v = (bytes.len() as u32).to_le_bytes().to_vec();
        v.extend_from_slice(bytes);
        v
    }

    fn sig(alg: u32, bytes: &[u8]) -> Vec<u8> {
        let mut v = alg.to_le_bytes().to_vec();
        v.extend(lp(bytes));
        lp(&v)
    }

    fn scheme(id: u32, sigs: &[Vec<u8>]) -> Vec<u8> {
        let mut v = id.to_le_bytes().to_vec();
        v.extend(lp(&sigs.concat()));
        lp(&v)
    }

    #[test]
    fn stamp_fields() {
        let mut attr = ATTR_STAMP_PROOF_OF_ROTATION.to_le_bytes().to_vec();
        attr.extend_from_slice(&1_u32.to_le_bytes());
        let attrs = lp(&lp(&attr));
        let mut inner = lp(b"STAMPCERT");
        inner.extend(lp(&[
            scheme(1, &[sig(0x0201, b"J")]),
            scheme(3, &[sig(0x0201, b"V3")]),
        ]
        .concat()));
        inner.extend(lp(&attrs));
        inner.extend(lp(&sig(0x0201, b"A")));
        let block = lp(&inner);
        let s = SourceStamp::parse(&block, 0, block.len()).unwrap();
        assert_eq!(s.certificate(), b"STAMPCERT");
        let schemes: Vec<_> = s.schemes().map(|x| x.unwrap()).collect();
        assert_eq!(schemes.iter().map(|x| x.id).collect::<Vec<_>>(), [1, 3]);
        let v3: Vec<_> = schemes[1].signatures.clone().map(|x| x.unwrap()).collect();
        assert_eq!((v3[0].alg, v3[0].bytes), (0x0201, &b"V3"[..]));
        assert_eq!(s.attributes_data(), Some(&attrs[..]));
        assert_eq!(s.attribute_signatures().unwrap().count(), 1);
        assert_eq!(s.lineage().unwrap().unwrap().version(), 1);
        // Without attributes.
        let mut inner = lp(b"C");
        inner.extend(lp(&[]));
        let block = lp(&inner);
        let s = SourceStamp::parse(&block, 0, block.len()).unwrap();
        assert_eq!((s.attributes_data(), s.lineage().unwrap()), (None, None));
        // Attributes without their signatures.
        let mut inner = lp(b"C");
        inner.extend(lp(&[]));
        inner.extend(lp(&attrs));
        let block = lp(&inner);
        assert!(SourceStamp::parse(&block, 0, block.len()).is_err());
    }

    #[test]
    fn signed_digests_sorted_by_id() {
        let mut out = Vec::new();
        write_signed_digests(&[(2, b"bb"), (1, b"a")], &mut |b| out.extend_from_slice(b));
        let mut want = Vec::new();
        for (id, d) in [(1_u32, &b"a"[..]), (2, b"bb")] {
            want.extend_from_slice(&(8 + d.len() as u32).to_le_bytes());
            want.extend_from_slice(&id.to_le_bytes());
            want.extend_from_slice(&(d.len() as u32).to_le_bytes());
            want.extend_from_slice(d);
        }
        assert_eq!(out, want);
    }
}
