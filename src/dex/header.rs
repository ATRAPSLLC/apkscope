//! The DEX `header_item` and the format version.
//!
//! Source: `art/libdexfile/dex/dex_file.h` (`DexFile::Header`,
//! `DexFile::HeaderV41`, `kDexEndianConstant`), `standard_dex_file.cc`
//! (`kDexMagic`, `kDexMagicVersions`), `dex_file.cc` (`GetVersion`,
//! `GetExpectedHeaderSize`, `HeaderOffset`, `ContainerSize`).

use crate::{
    blob::Blob,
    error::{Error, Result},
    reader::{bytes_at, u32_at},
};

/// The first four bytes of every DEX file (`kDexMagic`).
pub const DEX_MAGIC: [u8; 4] = *b"dex\n";

/// The endian tag of a little-endian file (`kDexEndianConstant`).
pub const ENDIAN_CONSTANT: u32 = 0x1234_5678;

/// The endian tag of a byte-swapped file, which Android never shipped.
pub const REVERSE_ENDIAN_CONSTANT: u32 = 0x7856_3412;

/// Size of the header of versions 035 to 040 (`sizeof(DexFile::Header)`).
pub const HEADER_SIZE: usize = 0x70;

/// Size of the header of version 041 (`sizeof(DexFile::HeaderV41)`).
pub const HEADER_SIZE_V41: usize = 0x78;

/// The highest version number this crate reads.
const MAX_VERSION: u16 = 41;

/// A DEX format version, from the magic.
///
/// The named versions are the ones ART accepts (`kDexMagicVersions`): 036 was
/// skipped on purpose, because an old Dalvik accepted it erroneously.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Version {
    /// 035: the original format.
    V035,
    /// 037: Android 7 (default methods).
    V037,
    /// 038: Android 8 (`invoke-polymorphic`, `invoke-custom`, call sites, method handles).
    V038,
    /// 039: Android 9 (`const-method-handle`, `const-method-type`).
    V039,
    /// 040: Android 10.
    V040,
    /// 041: Android 15 (the multi-DEX container).
    V041,
    /// Three digits ART does not accept (036, or a number below 041 not in
    /// its list). Read with the layout of the nearest version below.
    Other(u16),
}

impl Version {
    /// Returns the version of a number of three digits.
    pub fn from_number(n: u16) -> Self {
        match n {
            35 => Version::V035,
            37 => Version::V037,
            38 => Version::V038,
            39 => Version::V039,
            40 => Version::V040,
            41 => Version::V041,
            other => Version::Other(other),
        }
    }

    /// Returns the version number (35 for 035).
    pub fn number(self) -> u16 {
        match self {
            Version::V035 => 35,
            Version::V037 => 37,
            Version::V038 => 38,
            Version::V039 => 39,
            Version::V040 => 40,
            Version::V041 => 41,
            Version::Other(n) => n,
        }
    }

    /// Returns whether ART accepts the version.
    pub fn is_known(self) -> bool {
        !matches!(self, Version::Other(_))
    }

    /// Returns whether the header of this version has the container fields.
    pub fn has_container(self) -> bool {
        self.number() >= 41
    }

    /// Returns the header size the version defines (`GetExpectedHeaderSize`).
    pub fn expected_header_size(self) -> usize {
        if self.has_container() {
            HEADER_SIZE_V41
        } else {
            HEADER_SIZE
        }
    }
}

/// Reads the version from the eight magic bytes.
///
/// # Errors
///
/// [`Error::BadMagic`] if the bytes are not `dex\n`, three ASCII digits and a
/// NUL; [`Error::Unsupported`] for a version above 041.
fn read_version(magic: &[u8], offset: usize) -> Result<Version> {
    let bad = Error::BadMagic {
        what: "dex magic",
        offset,
    };
    let m: [u8; 8] = magic.get(..8).and_then(|m| m.try_into().ok()).ok_or(bad)?;
    let [d, e, x, nl, a, b, c, nul] = m;
    if [d, e, x, nl] != DEX_MAGIC || nul != 0 {
        return Err(bad);
    }
    let digit = |v: u8| v.is_ascii_digit().then(|| u16::from(v.wrapping_sub(b'0')));
    let (Some(a), Some(b), Some(c)) = (digit(a), digit(b), digit(c)) else {
        return Err(bad);
    };
    let n = a
        .saturating_mul(100)
        .saturating_add(b.saturating_mul(10))
        .saturating_add(c);
    if n > MAX_VERSION {
        return Err(Error::Unsupported {
            what: "dex version",
            value: u64::from(n),
        });
    }
    Ok(Version::from_number(n))
}

/// The DEX `header_item`. Fixed view of 0x70 bytes, or 0x78 when the version
/// and `header_size` say the container fields are present.
///
/// | Offset | Size | Field |
/// |---|---|---|
/// | 0x00 | 8 | `magic` (`dex\n` and the version, NUL-terminated) |
/// | 0x08 | 4 | `checksum` (Adler-32 of everything after this field) |
/// | 0x0c | 20 | `signature` (SHA-1 of everything after this field) |
/// | 0x20 | 4 | `file_size` |
/// | 0x24 | 4 | `header_size` |
/// | 0x28 | 4 | `endian_tag` |
/// | 0x2c | 4 | `link_size` |
/// | 0x30 | 4 | `link_off` |
/// | 0x34 | 4 | `map_off` |
/// | 0x38 | 4 | `string_ids_size` |
/// | 0x3c | 4 | `string_ids_off` |
/// | 0x40 | 4 | `type_ids_size` |
/// | 0x44 | 4 | `type_ids_off` |
/// | 0x48 | 4 | `proto_ids_size` |
/// | 0x4c | 4 | `proto_ids_off` |
/// | 0x50 | 4 | `field_ids_size` |
/// | 0x54 | 4 | `field_ids_off` |
/// | 0x58 | 4 | `method_ids_size` |
/// | 0x5c | 4 | `method_ids_off` |
/// | 0x60 | 4 | `class_defs_size` |
/// | 0x64 | 4 | `class_defs_off` |
/// | 0x68 | 4 | `data_size` |
/// | 0x6c | 4 | `data_off` |
/// | 0x70 | 4 | `container_size` (041) |
/// | 0x74 | 4 | `header_offset` (041) |
///
/// Source: `dex_file.h`, `DexFile::Header` and `DexFile::HeaderV41`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HeaderItem<'a> {
    /// The header's bytes: 0x70, or 0x78 with the container fields.
    bytes: Blob<&'a [u8]>,
    /// Offset of the header in the input.
    offset: usize,
    /// The version read from the magic.
    version: Version,
}

impl<'a> HeaderItem<'a> {
    /// Returns the header at `offset` of `data`.
    ///
    /// The container fields are read when the version is 041 or above, the
    /// stored `header_size` is at least 0x78, and the bytes are there (the
    /// condition of ART's `GetDataRange`).
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if fewer than 0x70 bytes remain; the errors of the
    /// magic (see [`Version`]).
    pub fn parse(data: &'a [u8], offset: usize) -> Result<Self> {
        let base = bytes_at(data, offset, HEADER_SIZE, "dex header")?;
        let version = read_version(base, offset)?;
        let header_size = u32_at(base, 0x24).unwrap_or(0);
        let wants_v41 = version.has_container()
            && usize::try_from(header_size).is_ok_and(|s| s >= HEADER_SIZE_V41);
        let bytes = if wants_v41 {
            bytes_at(data, offset, HEADER_SIZE_V41, "dex header container fields").unwrap_or(base)
        } else {
            base
        };
        Ok(HeaderItem {
            bytes: Blob(bytes),
            offset,
            version,
        })
    }

    /// Reads the little-endian `u32` at `at` within the header.
    fn field(&self, at: usize) -> u32 {
        u32_at(self.bytes.0, at).unwrap_or(0)
    }

    /// Returns the offset of the header in the input.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the header's bytes (0x70, or 0x78 with the container fields).
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes.0
    }

    /// Returns the eight magic bytes.
    pub fn magic(&self) -> [u8; 8] {
        self.bytes.0.first_chunk::<8>().copied().unwrap_or_default()
    }

    /// Returns the version from the magic.
    pub fn version(&self) -> Version {
        self.version
    }

    /// Returns the stored Adler-32 checksum.
    pub fn checksum(&self) -> u32 {
        self.field(0x08)
    }

    /// Returns the stored SHA-1 signature.
    pub fn signature(&self) -> [u8; 20] {
        self.bytes
            .0
            .get(0x0c..0x20)
            .and_then(|s| s.try_into().ok())
            .unwrap_or_default()
    }

    /// Returns the stored file size.
    pub fn file_size(&self) -> u32 {
        self.field(0x20)
    }

    /// Returns the stored header size.
    pub fn header_size(&self) -> u32 {
        self.field(0x24)
    }

    /// Returns the stored endian tag.
    pub fn endian_tag(&self) -> u32 {
        self.field(0x28)
    }

    /// Returns the size of the link section.
    pub fn link_size(&self) -> u32 {
        self.field(0x2c)
    }

    /// Returns the offset of the link section.
    pub fn link_off(&self) -> u32 {
        self.field(0x30)
    }

    /// Returns the offset of the map list.
    pub fn map_off(&self) -> u32 {
        self.field(0x34)
    }

    /// Returns the number of string ids.
    pub fn string_ids_size(&self) -> u32 {
        self.field(0x38)
    }

    /// Returns the offset of the string ids.
    pub fn string_ids_off(&self) -> u32 {
        self.field(0x3c)
    }

    /// Returns the number of type ids.
    pub fn type_ids_size(&self) -> u32 {
        self.field(0x40)
    }

    /// Returns the offset of the type ids.
    pub fn type_ids_off(&self) -> u32 {
        self.field(0x44)
    }

    /// Returns the number of proto ids.
    pub fn proto_ids_size(&self) -> u32 {
        self.field(0x48)
    }

    /// Returns the offset of the proto ids.
    pub fn proto_ids_off(&self) -> u32 {
        self.field(0x4c)
    }

    /// Returns the number of field ids.
    pub fn field_ids_size(&self) -> u32 {
        self.field(0x50)
    }

    /// Returns the offset of the field ids.
    pub fn field_ids_off(&self) -> u32 {
        self.field(0x54)
    }

    /// Returns the number of method ids.
    pub fn method_ids_size(&self) -> u32 {
        self.field(0x58)
    }

    /// Returns the offset of the method ids.
    pub fn method_ids_off(&self) -> u32 {
        self.field(0x5c)
    }

    /// Returns the number of class definitions.
    pub fn class_defs_size(&self) -> u32 {
        self.field(0x60)
    }

    /// Returns the offset of the class definitions.
    pub fn class_defs_off(&self) -> u32 {
        self.field(0x64)
    }

    /// Returns the size of the data section (zero in a 041 container).
    pub fn data_size(&self) -> u32 {
        self.field(0x68)
    }

    /// Returns the offset of the data section (zero in a 041 container).
    pub fn data_off(&self) -> u32 {
        self.field(0x6c)
    }

    /// Returns whether the header has the 041 container fields.
    pub fn has_container(&self) -> bool {
        self.bytes.0.len() >= HEADER_SIZE_V41
    }

    /// Returns the size of the whole container (041), `None` before 041.
    pub fn container_size(&self) -> Option<u32> {
        self.has_container().then(|| self.field(0x70))
    }

    /// Returns the offset of this header in its container (041), `None` before 041.
    pub fn header_offset(&self) -> Option<u32> {
        self.has_container().then(|| self.field(0x74))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns a header of `version` with each field distinct.
    fn header(version: &[u8; 3], header_size: u32) -> Vec<u8> {
        let mut h = Vec::new();
        h.extend_from_slice(b"dex\n");
        h.extend_from_slice(version);
        h.push(0);
        h.extend_from_slice(&0xaabb_ccdd_u32.to_le_bytes());
        h.extend((1..=20).map(|i| i as u8));
        h.extend_from_slice(&0x1000_u32.to_le_bytes());
        h.extend_from_slice(&header_size.to_le_bytes());
        h.extend_from_slice(&ENDIAN_CONSTANT.to_le_bytes());
        for i in 0..17_u32 {
            h.extend_from_slice(&(0x100 + i).to_le_bytes());
        }
        h.extend_from_slice(&0x2000_u32.to_le_bytes());
        h.extend_from_slice(&0x30_u32.to_le_bytes());
        h
    }

    #[test]
    fn reads_every_field() {
        let h = header(b"035", 0x70);
        let v = HeaderItem::parse(&h, 0).unwrap();
        assert_eq!(v.version(), Version::V035);
        assert_eq!(&v.magic(), b"dex\n035\0");
        assert_eq!(v.checksum(), 0xaabb_ccdd);
        assert_eq!(v.signature()[0], 1);
        assert_eq!(v.signature()[19], 20);
        assert_eq!(v.file_size(), 0x1000);
        assert_eq!(v.header_size(), 0x70);
        assert_eq!(v.endian_tag(), ENDIAN_CONSTANT);
        let fields = [
            v.link_size(),
            v.link_off(),
            v.map_off(),
            v.string_ids_size(),
            v.string_ids_off(),
            v.type_ids_size(),
            v.type_ids_off(),
            v.proto_ids_size(),
            v.proto_ids_off(),
            v.field_ids_size(),
            v.field_ids_off(),
            v.method_ids_size(),
            v.method_ids_off(),
            v.class_defs_size(),
            v.class_defs_off(),
            v.data_size(),
            v.data_off(),
        ];
        let expected: Vec<u32> = (0..17).map(|i| 0x100 + i).collect();
        assert_eq!(fields.to_vec(), expected);
        assert!(!v.has_container());
        assert_eq!(v.container_size(), None);
        assert_eq!(v.header_offset(), None);
        assert_eq!(v.bytes().len(), HEADER_SIZE);
    }

    #[test]
    fn v41_reads_container_fields() {
        let h = header(b"041", 0x78);
        let v = HeaderItem::parse(&h, 0).unwrap();
        assert_eq!(v.version(), Version::V041);
        assert_eq!(v.container_size(), Some(0x2000));
        assert_eq!(v.header_offset(), Some(0x30));
        // A 041 header whose header_size is 0x70 has no container fields, as in GetDataRange.
        let h = header(b"041", 0x70);
        assert_eq!(HeaderItem::parse(&h, 0).unwrap().container_size(), None);
        // Container fields cut off: the 0x70 header is still read.
        let h = header(b"041", 0x78);
        assert_eq!(
            HeaderItem::parse(&h[..0x74], 0).unwrap().container_size(),
            None
        );
    }

    #[test]
    fn versions() {
        for (digits, version) in [
            (b"035", Version::V035),
            (b"036", Version::Other(36)),
            (b"037", Version::V037),
            (b"038", Version::V038),
            (b"039", Version::V039),
            (b"040", Version::V040),
            (b"041", Version::V041),
            (b"009", Version::Other(9)),
        ] {
            let h = header(digits, 0x70);
            let v = HeaderItem::parse(&h, 0).unwrap().version();
            assert_eq!(v, version);
            assert_eq!(Version::from_number(v.number()), v);
        }
        assert!(Version::V041.has_container());
        assert!(!Version::V040.has_container());
        assert_eq!(Version::V041.expected_header_size(), 0x78);
        assert!(!Version::Other(36).is_known());
        assert!(Version::V035.is_known());
    }

    #[test]
    fn bad_magic_and_versions_are_errors() {
        let h = header(b"042", 0x70);
        assert_eq!(
            HeaderItem::parse(&h, 0).unwrap_err(),
            Error::Unsupported {
                what: "dex version",
                value: 42
            }
        );
        let h = header(b"0a5", 0x70);
        assert!(matches!(
            HeaderItem::parse(&h, 0),
            Err(Error::BadMagic { .. })
        ));
        let mut h = header(b"035", 0x70);
        h[7] = b'x';
        assert!(matches!(
            HeaderItem::parse(&h, 0),
            Err(Error::BadMagic { .. })
        ));
        let mut h = header(b"035", 0x70);
        h[0] = b'D';
        assert!(matches!(
            HeaderItem::parse(&h, 0),
            Err(Error::BadMagic { .. })
        ));
        let h = header(b"035", 0x70);
        assert!(matches!(
            HeaderItem::parse(&h[..0x6f], 0),
            Err(Error::Truncated { .. })
        ));
        assert!(matches!(
            HeaderItem::parse(&h[..0x70], 1),
            Err(Error::Truncated { .. })
        ));
    }
}
