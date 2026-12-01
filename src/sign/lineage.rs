//! The proof-of-rotation record of a v3 signer: the chain of signing
//! certificates, each signed by the one before.
//!
//! | Field | Content |
//! |---|---|
//! | `u32` | version |
//! | levels | each length-prefixed: signed data, `u32` flags, `u32` signature algorithm, signature |
//!
//! A level's signed data is a length-prefixed certificate (X.509 DER) and
//! the `u32` algorithm the previous level signs it with; the signature over
//! it is made with the previous level's key, by the previous level's
//! algorithm (the first level's is not checked). The last level's
//! certificate is the signer's.
//!
//! Source: `frameworks/base/core/java/android/util/apk/ApkSigningBlockUtils.java`
//! (`verifyProofOfRotationStruct`) at `android17-release`.

use core::iter::FusedIterator;

use crate::{
    error::{Error, Result},
    limits::Limits,
    reader::u32_at,
    sign::scheme::{Record, Records},
};

/// A proof-of-rotation record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lineage<'a> {
    /// The whole input.
    data: &'a [u8],
    /// Offset of the record.
    offset: usize,
    /// End of the record.
    end: usize,
}

impl<'a> Lineage<'a> {
    /// Returns the record from `offset` to `end` of `data` (the value of
    /// the attribute).
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if it has no room for its version.
    pub fn new(data: &'a [u8], offset: usize, end: usize) -> Result<Self> {
        let end = end.min(data.len());
        if end.saturating_sub(offset) < 4 {
            return Err(Error::Truncated {
                what: "proof of rotation version",
                offset,
                needed: 4,
                available: end.saturating_sub(offset),
            });
        }
        Ok(Lineage { data, offset, end })
    }

    /// Returns the version.
    pub fn version(&self) -> u32 {
        u32_at(self.data, self.offset).unwrap_or(0)
    }

    /// Returns the levels, oldest first, at most
    /// [`Limits::lineage_nodes`] of them.
    pub fn levels(&self, limits: &Limits) -> Levels<'a> {
        Levels {
            data: self.data,
            records: Records::new(
                self.data,
                self.offset.saturating_add(4),
                self.end,
                "proof of rotation level",
            ),
            left: limits.lineage_nodes,
        }
    }
}

/// One level of a lineage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Level<'a> {
    /// Offset of the level.
    pub offset: usize,
    /// The signed data: the certificate and the signed algorithm.
    pub signed_data: &'a [u8],
    /// The certificate, X.509 DER.
    pub certificate: &'a [u8],
    /// The algorithm the signed data names for this level's signature.
    pub signed_alg: u32,
    /// The capability flags.
    pub flags: u32,
    /// The algorithm of the signature over the signed data.
    pub alg: u32,
    /// The signature over the signed data, by the previous level's key.
    pub signature: &'a [u8],
}

/// The levels of a lineage. Stream: a bad level, or one past the limit,
/// ends it with an error.
#[derive(Debug, Clone)]
pub struct Levels<'a> {
    /// The whole input.
    data: &'a [u8],
    /// The level records.
    records: Records<'a>,
    /// Levels the limit still allows.
    left: u32,
}

impl<'a> Levels<'a> {
    /// Reads the level in `r`.
    fn level(&self, r: Record<'a>) -> Result<Level<'a>> {
        let data = self.data;
        let end = r.offset.saturating_add(r.bytes.len());
        let mut fields = Records::new(data, r.offset, end, "proof of rotation signed data");
        let signed = fields.next().unwrap_or(Err(Error::Truncated {
            what: "proof of rotation signed data",
            offset: r.offset,
            needed: 4,
            available: 0,
        }))?;
        let after = signed.offset.saturating_add(signed.bytes.len());
        let flags = field(data, after, end, "proof of rotation flags")?;
        let alg = field(
            data,
            after.saturating_add(4),
            end,
            "proof of rotation algorithm",
        )?;
        let mut rest = Records::new(
            data,
            after.saturating_add(8),
            end,
            "proof of rotation signature",
        );
        let signature = rest.next().unwrap_or(Err(Error::Truncated {
            what: "proof of rotation signature",
            offset: after.saturating_add(8),
            needed: 4,
            available: 0,
        }))?;
        let sd_end = signed.offset.saturating_add(signed.bytes.len());
        let mut inner = Records::new(data, signed.offset, sd_end, "proof of rotation certificate");
        let certificate = inner.next().unwrap_or(Err(Error::Truncated {
            what: "proof of rotation certificate",
            offset: signed.offset,
            needed: 4,
            available: 0,
        }))?;
        let cert_end = certificate.offset.saturating_add(certificate.bytes.len());
        let signed_alg = field(data, cert_end, sd_end, "proof of rotation signed algorithm")?;
        Ok(Level {
            offset: r.offset,
            signed_data: signed.bytes,
            certificate: certificate.bytes,
            signed_alg,
            flags,
            alg,
            signature: signature.bytes,
        })
    }
}

impl<'a> Iterator for Levels<'a> {
    type Item = Result<Level<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        let r = match self.records.next()? {
            Ok(r) => r,
            Err(e) => return Some(Err(e)),
        };
        if self.left == 0 {
            self.records = Records::new(self.data, 0, 0, "proof of rotation level");
            return Some(Err(Error::LimitExceeded {
                what: "lineage_nodes",
                limit: 0,
            }));
        }
        self.left = self.left.saturating_sub(1);
        let level = self.level(r);
        if level.is_err() {
            // The platform's parse of the whole record fails.
            self.records = Records::new(self.data, 0, 0, "proof of rotation level");
        }
        Some(level)
    }
}

impl FusedIterator for Levels<'_> {}

/// Reads a `u32` at `at`, which must end by `end`.
fn field(data: &[u8], at: usize, end: usize, what: &'static str) -> Result<u32> {
    if end.saturating_sub(at) < 4 {
        return Err(Error::Truncated {
            what,
            offset: at,
            needed: 4,
            available: end.saturating_sub(at),
        });
    }
    Ok(u32_at(data, at).unwrap_or(0))
}
