//! APK Signature Scheme v4: the `.idsig` file beside an APK.
//!
//! | Field | Content |
//! |---|---|
//! | `u32` | version (2 is the one the platform supports) |
//! | hashing info | length-prefixed: `u32` hash algorithm (1, SHA-256), `u8` log2 block size (12), salt, root hash |
//! | signing infos | length-prefixed: a signing info, then signing info blocks |
//!
//! A signing info is the APK's content digest, the certificate, additional
//! data, the public key, a `u32` signature algorithm and the signature,
//! each length-prefixed but the algorithm; a signing info block is a `u32`
//! scheme block id and a length-prefixed signing info. Every length is a
//! `u32`; the platform reads at most 8096 bytes for the two parts together.
//! The signature covers bytes the file does not hold
//! ([`V4Signature::write_signed_data`]); the root hash is the fs-verity
//! tree of the whole APK with the salt ([`fs_verity_root`](super::digest::fs_verity_root)).
//!
//! Source: `frameworks/base/core/java/android/os/incremental/V4Signature.java`
//! (`readFrom`, `HashingInfo.fromByteArray`, `SigningInfo.fromByteBuffer`,
//! `SigningInfos.fromByteArray`, `getSignedData`) at `android17-release`.

use core::iter::FusedIterator;

use crate::{
    error::{Error, Result},
    reader::{u8_at, u32_at},
    sign::scheme::{Record, Records},
};

/// The version the platform supports.
pub const V4_VERSION: u32 = 2;
/// The hash algorithm id of SHA-256.
pub const HASH_SHA256: u32 = 1;
/// The log2 block size of 4096-byte blocks.
pub const LOG2_BLOCK_4096: u8 = 12;
/// The most bytes of hashing and signing info together
/// (`INCFS_MAX_SIGNATURE_SIZE`).
pub const MAX_SIGNATURE_SIZE: u32 = 8096;

/// A v4 signature file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V4Signature<'a> {
    /// The file.
    data: &'a [u8],
    /// The hashing info.
    hashing: Option<Record<'a>>,
    /// The signing infos.
    signing: Option<Record<'a>>,
}

/// Reads a length-prefixed part as `readBytes(stream, maxSize)` does: `None`
/// at the end of the file.
fn part<'a>(data: &'a [u8], at: usize, max: u32, what: &'static str) -> Result<Option<Record<'a>>> {
    if data.len().saturating_sub(at) < 4 {
        return Ok(None);
    }
    let size = u32_at(data, at).unwrap_or(0);
    if size > i32::MAX.unsigned_abs() || size > max {
        return Err(Error::OutOfBounds {
            what,
            offset: u64::from(size),
            limit: u64::from(max),
        });
    }
    let start = at.saturating_add(4);
    let end = start.saturating_add(size as usize);
    Ok(data.get(start..end).map(|bytes| Record {
        offset: start,
        bytes,
    }))
}

impl<'a> V4Signature<'a> {
    /// Reads the file `data` as `V4Signature.readFrom` does: a part cut short
    /// by the end of the file is absent.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] without a version; [`Error::OutOfBounds`] for a
    /// part longer than what is left of the 8096 bytes.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        if data.len() < 4 {
            return Err(Error::Truncated {
                what: "v4 signature version",
                offset: 0,
                needed: 4,
                available: data.len(),
            });
        }
        let hashing = part(data, 4, MAX_SIGNATURE_SIZE, "v4 hashing info")?;
        let used = hashing.map_or(0, |h| u32::try_from(h.bytes.len()).unwrap_or(u32::MAX));
        let signing = match hashing {
            None => None,
            Some(h) => part(
                data,
                h.offset.saturating_add(h.bytes.len()),
                MAX_SIGNATURE_SIZE.saturating_sub(used),
                "v4 signing info",
            )?,
        };
        Ok(V4Signature {
            data,
            hashing,
            signing,
        })
    }

    /// Returns the version.
    pub fn version(&self) -> u32 {
        u32_at(self.data, 0).unwrap_or(0)
    }

    /// Returns whether the platform supports the version.
    pub fn is_version_supported(&self) -> bool {
        self.version() == V4_VERSION
    }

    /// Returns the hashing info.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if its fields do not fit.
    pub fn hashing_info(&self) -> Result<Option<HashingInfo<'a>>> {
        let Some(h) = self.hashing else {
            return Ok(None);
        };
        let end = h.offset.saturating_add(h.bytes.len());
        let short = |at: usize, needed: usize| Error::Truncated {
            what: "v4 hashing info",
            offset: at,
            needed,
            available: end.saturating_sub(at),
        };
        if h.bytes.len() < 5 {
            return Err(short(h.offset, 5));
        }
        let mut rest = Records::new(
            self.data,
            h.offset.saturating_add(5),
            end,
            "v4 hashing info",
        );
        let salt = rest
            .next()
            .unwrap_or(Err(short(h.offset.saturating_add(5), 4)))?;
        let root = rest
            .next()
            .unwrap_or(Err(short(salt.offset.saturating_add(salt.bytes.len()), 4)))?;
        Ok(Some(HashingInfo {
            hash_algorithm: u32_at(self.data, h.offset).unwrap_or(0),
            log2_block_size: u8_at(self.data, h.offset.saturating_add(4)).unwrap_or(0),
            salt: salt.bytes,
            root_hash: root.bytes,
        }))
    }

    /// Returns the signing info.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if its fields do not fit.
    pub fn signing_info(&self) -> Result<Option<SigningInfo<'a>>> {
        let Some(s) = self.signing else {
            return Ok(None);
        };
        signing_info(self.data, s.offset, s.offset.saturating_add(s.bytes.len())).map(Some)
    }

    /// Returns the signing info blocks after the signing info.
    ///
    /// # Errors
    ///
    /// The errors of [`V4Signature::signing_info`].
    pub fn blocks(&self) -> Result<SigningInfoBlocks<'a>> {
        let (at, end) = match (self.signing, self.signing_info()?) {
            (Some(s), Some(info)) => (info.end, s.offset.saturating_add(s.bytes.len())),
            _ => (0, 0),
        };
        Ok(SigningInfoBlocks {
            data: self.data,
            at,
            end,
            done: false,
        })
    }

    /// Feeds into `sink` the bytes the signature of `info` covers, for an
    /// APK of `apk_size` bytes (`getSignedData`): the `u32` total size, the
    /// `u64` APK size, the hash algorithm, the log2 block size, then the
    /// salt, the root hash, the APK digest, the certificate and the
    /// additional data, each length-prefixed.
    pub fn write_signed_data(
        hashing: &HashingInfo<'_>,
        info: &SigningInfo<'_>,
        apk_size: u64,
        sink: &mut impl FnMut(&[u8]),
    ) {
        let parts = [
            hashing.salt,
            hashing.root_hash,
            info.apk_digest,
            info.certificate,
            info.additional_data,
        ];
        let size = parts
            .iter()
            .map(|p| p.len().saturating_add(4))
            .fold(17_usize, usize::saturating_add);
        sink(&u32::try_from(size).unwrap_or(u32::MAX).to_le_bytes());
        sink(&apk_size.to_le_bytes());
        sink(&hashing.hash_algorithm.to_le_bytes());
        sink(&[hashing.log2_block_size]);
        for p in parts {
            sink(&u32::try_from(p.len()).unwrap_or(u32::MAX).to_le_bytes());
            sink(p);
        }
    }
}

/// The hashing info of a v4 signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashingInfo<'a> {
    /// The hash algorithm ([`HASH_SHA256`]).
    pub hash_algorithm: u32,
    /// The log2 of the block size ([`LOG2_BLOCK_4096`]).
    pub log2_block_size: u8,
    /// The salt.
    pub salt: &'a [u8],
    /// The fs-verity root hash of the APK.
    pub root_hash: &'a [u8],
}

/// A signing info of a v4 signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigningInfo<'a> {
    /// The APK's v2 or v3 content digest.
    pub apk_digest: &'a [u8],
    /// The certificate, X.509 DER.
    pub certificate: &'a [u8],
    /// Additional data.
    pub additional_data: &'a [u8],
    /// The public key, `SubjectPublicKeyInfo` DER.
    pub public_key: &'a [u8],
    /// The signature algorithm id.
    pub signature_algorithm: u32,
    /// The signature.
    pub signature: &'a [u8],
    /// The offset after the signing info.
    end: usize,
}

/// Reads a signing info from `at` to `end` of `data`
/// (`SigningInfo.fromByteBuffer`).
fn signing_info(data: &[u8], at: usize, end: usize) -> Result<SigningInfo<'_>> {
    let mut fields = Records::new(data, at, end, "v4 signing info");
    let missing = |at: usize| Error::Truncated {
        what: "v4 signing info",
        offset: at,
        needed: 4,
        available: end.saturating_sub(at),
    };
    let mut next = |at: usize| fields.next().unwrap_or(Err(missing(at)));
    let apk_digest = next(at)?;
    let certificate = next(at)?;
    let additional_data = next(at)?;
    let public_key = next(at)?;
    let alg_at = public_key.offset.saturating_add(public_key.bytes.len());
    if end.saturating_sub(alg_at) < 4 {
        return Err(missing(alg_at));
    }
    let mut rest = Records::new(data, alg_at.saturating_add(4), end, "v4 signature");
    let signature = rest
        .next()
        .unwrap_or(Err(missing(alg_at.saturating_add(4))))?;
    Ok(SigningInfo {
        apk_digest: apk_digest.bytes,
        certificate: certificate.bytes,
        additional_data: additional_data.bytes,
        public_key: public_key.bytes,
        signature_algorithm: u32_at(data, alg_at).unwrap_or(0),
        signature: signature.bytes,
        end: signature.offset.saturating_add(signature.bytes.len()),
    })
}

/// A signing info block: the signing info for another scheme block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigningInfoBlock<'a> {
    /// The scheme block id (v3.1, for example).
    pub block_id: u32,
    /// The signing info.
    pub signing_info: SigningInfo<'a>,
}

/// The signing info blocks. Stream: a block that does not read ends it.
#[derive(Debug, Clone)]
pub struct SigningInfoBlocks<'a> {
    /// The file.
    data: &'a [u8],
    /// Offset of the next block.
    at: usize,
    /// The end of the signing infos.
    end: usize,
    /// Whether the walk has ended.
    done: bool,
}

impl<'a> Iterator for SigningInfoBlocks<'a> {
    type Item = Result<SigningInfoBlock<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.at >= self.end {
            return None;
        }
        self.done = true;
        if self.end.saturating_sub(self.at) < 4 {
            return Some(Err(Error::Truncated {
                what: "v4 signing info block id",
                offset: self.at,
                needed: 4,
                available: self.end.saturating_sub(self.at),
            }));
        }
        let block_id = u32_at(self.data, self.at).unwrap_or(0);
        let info = match Records::new(
            self.data,
            self.at.saturating_add(4),
            self.end,
            "v4 signing info block",
        )
        .next()
        {
            None => return None,
            Some(Err(e)) => return Some(Err(e)),
            Some(Ok(r)) => r,
        };
        let signing = match signing_info(
            self.data,
            info.offset,
            info.offset.saturating_add(info.bytes.len()),
        ) {
            Ok(s) => s,
            Err(e) => return Some(Err(e)),
        };
        self.at = info.offset.saturating_add(info.bytes.len());
        self.done = false;
        Some(Ok(SigningInfoBlock {
            block_id,
            signing_info: signing,
        }))
    }
}

impl FusedIterator for SigningInfoBlocks<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    fn lp(bytes: &[u8]) -> Vec<u8> {
        let mut v = (bytes.len() as u32).to_le_bytes().to_vec();
        v.extend_from_slice(bytes);
        v
    }

    fn info(tag: u8) -> Vec<u8> {
        let mut v = Vec::new();
        for f in [&[tag, 1][..], &[tag, 2], &[tag, 3], &[tag, 4]] {
            v.extend(lp(f));
        }
        v.extend_from_slice(&0x0103_u32.to_le_bytes());
        v.extend(lp(&[tag, 5]));
        v
    }

    fn file(blocks: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let mut hashing = HASH_SHA256.to_le_bytes().to_vec();
        hashing.push(LOG2_BLOCK_4096);
        hashing.extend(lp(b"SALT"));
        hashing.extend(lp(&[7; 32]));
        let mut signing = info(0xa0);
        for (id, b) in blocks {
            signing.extend_from_slice(&id.to_le_bytes());
            signing.extend(lp(b));
        }
        let mut d = V4_VERSION.to_le_bytes().to_vec();
        d.extend(lp(&hashing));
        d.extend(lp(&signing));
        d
    }

    #[test]
    fn fields_and_blocks() {
        let d = file(&[(0x1b93_ad61, info(0xb0))]);
        let v = V4Signature::parse(&d).unwrap();
        assert!(v.is_version_supported());
        let h = v.hashing_info().unwrap().unwrap();
        assert_eq!(
            (h.hash_algorithm, h.log2_block_size, h.salt, h.root_hash),
            (1, 12, &b"SALT"[..], &[7; 32][..])
        );
        let s = v.signing_info().unwrap().unwrap();
        assert_eq!(
            (
                s.apk_digest,
                s.certificate,
                s.additional_data,
                s.public_key,
                s.signature_algorithm,
                s.signature
            ),
            (
                &[0xa0, 1][..],
                &[0xa0, 2][..],
                &[0xa0, 3][..],
                &[0xa0, 4][..],
                0x0103,
                &[0xa0, 5][..]
            )
        );
        let blocks: Vec<_> = v.blocks().unwrap().map(|b| b.unwrap()).collect();
        assert_eq!(blocks.len(), 1);
        assert_eq!(
            (blocks[0].block_id, blocks[0].signing_info.certificate),
            (0x1b93_ad61, &[0xb0, 2][..])
        );
        // The signed data.
        let mut signed = Vec::new();
        V4Signature::write_signed_data(&h, &s, 12345, &mut |b| signed.extend_from_slice(b));
        let mut want = Vec::new();
        let parts: [&[u8]; 5] = [b"SALT", &[7; 32], &[0xa0, 1], &[0xa0, 2], &[0xa0, 3]];
        let size = 17 + parts.iter().map(|p| p.len() + 4).sum::<usize>();
        want.extend_from_slice(&(size as u32).to_le_bytes());
        want.extend_from_slice(&12345_u64.to_le_bytes());
        want.extend_from_slice(&1_u32.to_le_bytes());
        want.push(12);
        for p in parts {
            want.extend(lp(p));
        }
        assert_eq!(signed, want);
    }

    #[test]
    fn hostile_files() {
        assert!(V4Signature::parse(&[2, 0]).is_err());
        // A version alone: both parts absent.
        let v = V4Signature::parse(&[3, 0, 0, 0]).unwrap();
        assert!(!v.is_version_supported());
        assert_eq!(
            (v.hashing_info().unwrap(), v.signing_info().unwrap()),
            (None, None)
        );
        // A hashing info longer than the limit.
        let mut d = 2_u32.to_le_bytes().to_vec();
        d.extend_from_slice(&9000_u32.to_le_bytes());
        assert!(V4Signature::parse(&d).is_err());
        // A signing info longer than what the hashing info leaves.
        let mut d = 2_u32.to_le_bytes().to_vec();
        d.extend(lp(&[0; 8000]));
        d.extend_from_slice(&200_u32.to_le_bytes());
        assert!(V4Signature::parse(&d).is_err());
        // A part cut short by the end of the file is absent.
        let mut d = 2_u32.to_le_bytes().to_vec();
        d.extend_from_slice(&50_u32.to_le_bytes());
        d.extend_from_slice(&[0; 10]);
        assert_eq!(
            V4Signature::parse(&d).unwrap().hashing_info().unwrap(),
            None
        );
        // A short hashing info.
        let mut d = 2_u32.to_le_bytes().to_vec();
        d.extend(lp(&[1, 0, 0, 0, 12, 9]));
        assert!(V4Signature::parse(&d).unwrap().hashing_info().is_err());
    }
}
