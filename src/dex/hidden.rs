//! Hidden API restrictions: `hiddenapi_class_data_item`.
//!
//! Platform DEX files carry, for each class with class data, one ULEB128 flag
//! value per field and method, in class-data order (static fields, instance
//! fields, direct methods, virtual methods). The item starts with its total
//! size and one offset per class definition (zero: no flags for that class),
//! each relative to the start of the item.
//!
//! Sources: `art/libdexfile/dex/dex_file_structs.h` (`HiddenapiClassData`),
//! `dex_file_verifier.cc` (`CheckIntraHiddenapiClassData`,
//! `CheckInterHiddenapiClassData`), `art/libartbase/base/hiddenapi_flags.h`
//! (`ApiList`: the low four bits are the list, bits 4 and 5 the domain APIs).

use core::iter::FusedIterator;

use crate::{
    blob::Blob,
    error::Result,
    leb,
    reader::{bytes_at, u32_at},
};

/// The restriction list of a member (the low four bits of its flags).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApiList {
    /// `sdk` (0): public API.
    Sdk,
    /// `unsupported` (1): `@UnsupportedAppUsage`.
    Unsupported,
    /// `blocked` (2).
    Blocked,
    /// `max-target-o` (3).
    MaxTargetO,
    /// `max-target-p` (4).
    MaxTargetP,
    /// `max-target-q` (5).
    MaxTargetQ,
    /// `max-target-r` (6).
    MaxTargetR,
    /// `max-target-s` (7).
    MaxTargetS,
    /// A value of 8 to 14, which ART reads as `unsupported`.
    Future(u8),
    /// `0xf`: no list (only domain flags).
    Invalid,
}

impl ApiList {
    /// Returns the list of a flags value.
    pub fn from_flags(flags: u32) -> Self {
        match flags & 0xf {
            0 => ApiList::Sdk,
            1 => ApiList::Unsupported,
            2 => ApiList::Blocked,
            3 => ApiList::MaxTargetO,
            4 => ApiList::MaxTargetP,
            5 => ApiList::MaxTargetQ,
            6 => ApiList::MaxTargetR,
            7 => ApiList::MaxTargetS,
            0xf => ApiList::Invalid,
            other => ApiList::Future(other as u8),
        }
    }

    /// Returns the name ART gives the list (`kValueNames`).
    pub fn name(self) -> &'static str {
        match self {
            ApiList::Sdk => "sdk",
            ApiList::Unsupported => "unsupported",
            ApiList::Blocked => "blocked",
            ApiList::MaxTargetO => "max-target-o",
            ApiList::MaxTargetP => "max-target-p",
            ApiList::MaxTargetQ => "max-target-q",
            ApiList::MaxTargetR => "max-target-r",
            ApiList::MaxTargetS => "max-target-s",
            ApiList::Future(_) => "max-target-future",
            ApiList::Invalid => "invalid",
        }
    }
}

/// The hidden API flags of one member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HiddenApiFlags(pub u32);

impl HiddenApiFlags {
    /// The `core-platform-api` domain bit.
    pub const CORE_PLATFORM_API: u32 = 1 << 4;
    /// The `test-api` domain bit.
    pub const TEST_API: u32 = 1 << 5;

    /// Returns the restriction list.
    pub fn list(self) -> ApiList {
        ApiList::from_flags(self.0)
    }

    /// Returns whether the member is a core platform API.
    pub fn is_core_platform_api(self) -> bool {
        self.0 & Self::CORE_PLATFORM_API != 0
    }

    /// Returns whether the member is a test API.
    pub fn is_test_api(self) -> bool {
        self.0 & Self::TEST_API != 0
    }

    /// Returns whether bits outside the list and the two domains are set,
    /// which ART's verifier rejects.
    pub fn has_unknown_bits(self) -> bool {
        self.0 & !0x3f != 0
    }
}

/// The `hiddenapi_class_data_item`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HiddenApi<'a> {
    /// The data.
    data: Blob<&'a [u8]>,
    /// Offset of the item.
    offset: usize,
    /// The stored total size.
    size: u32,
    /// The number of class definitions (offsets in the header).
    classes: u32,
}

impl<'a> HiddenApi<'a> {
    /// Returns the item at `offset` of `data`, for a file of `classes` class
    /// definitions.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`](crate::error::Error::Truncated) if the size field
    /// does not fit.
    pub fn parse(data: &'a [u8], offset: usize, classes: u32) -> Result<Self> {
        let size = bytes_at(data, offset, 4, "dex hiddenapi_class_data_item.size")
            .map(|b| u32_at(b, 0).unwrap_or(0))?;
        Ok(HiddenApi {
            data: Blob(data),
            offset,
            size,
            classes,
        })
    }

    /// Returns the offset of the item.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the stored total size.
    pub fn size(&self) -> u32 {
        self.size
    }

    /// Returns the stored offset of the flags of class definition `class`
    /// (relative to the item; zero for none), or `None` past the header.
    pub fn class_offset(&self, class: u32) -> Option<u32> {
        if class >= self.classes {
            return None;
        }
        let at = usize::try_from(class)
            .ok()?
            .checked_mul(4)?
            .checked_add(4)?
            .checked_add(self.offset)?;
        u32_at(self.data.0, at)
    }

    /// Returns the flags of class definition `class`, one value per member
    /// in class-data order, or `None` if the class has none.
    pub fn class_flags(&self, class: u32) -> Option<FlagValues<'a>> {
        let rel = self.class_offset(class)?;
        if rel == 0 {
            return None;
        }
        Some(FlagValues {
            data: self.data,
            pos: self
                .offset
                .saturating_add(usize::try_from(rel).unwrap_or(usize::MAX)),
            failed: false,
        })
    }
}

/// The flag values of one class. Unbounded by itself: take as many as the
/// class has members. Fused after the first error.
#[derive(Debug, Clone)]
pub struct FlagValues<'a> {
    /// The data.
    data: Blob<&'a [u8]>,
    /// Offset of the next value.
    pos: usize,
    /// Whether an error ended the stream.
    failed: bool,
}

impl FlagValues<'_> {
    /// Returns the offset of the next value.
    pub fn offset(&self) -> usize {
        self.pos
    }
}

impl Iterator for FlagValues<'_> {
    type Item = Result<HiddenApiFlags>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        match leb::uleb128(self.data.0, self.pos, "dex hiddenapi flags") {
            Ok(v) => {
                self.pos = self.pos.saturating_add(v.len);
                Some(Ok(HiddenApiFlags(v.value)))
            }
            Err(e) => {
                self.failed = true;
                Some(Err(e))
            }
        }
    }
}

impl FusedIterator for FlagValues<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_and_domains() {
        assert_eq!(ApiList::from_flags(0), ApiList::Sdk);
        assert_eq!(ApiList::from_flags(0x12).name(), "blocked");
        assert_eq!(ApiList::from_flags(7), ApiList::MaxTargetS);
        assert_eq!(ApiList::from_flags(9), ApiList::Future(9));
        assert_eq!(ApiList::from_flags(0xf), ApiList::Invalid);
        let f = HiddenApiFlags(0x3f);
        assert!(f.is_core_platform_api() && f.is_test_api());
        assert!(!f.has_unknown_bits());
        assert!(HiddenApiFlags(0x40).has_unknown_bits());
        for v in 0..=7 {
            assert_ne!(ApiList::from_flags(v).name(), "invalid");
        }
    }

    #[test]
    fn per_class_flag_streams() {
        // Two classes: the first without flags, the second with three values.
        let mut d = vec![0xee];
        d.extend_from_slice(&15_u32.to_le_bytes());
        d.extend_from_slice(&0_u32.to_le_bytes());
        d.extend_from_slice(&12_u32.to_le_bytes());
        d.extend_from_slice(&[0x00, 0x11, 0x02]);
        let h = HiddenApi::parse(&d, 1, 2).unwrap();
        assert_eq!(h.size(), 15);
        assert!(h.class_flags(0).is_none());
        assert_eq!(h.class_offset(2), None);
        let v: Vec<_> = h
            .class_flags(1)
            .unwrap()
            .take(3)
            .map(|f| f.unwrap())
            .collect();
        assert_eq!(
            v,
            [HiddenApiFlags(0), HiddenApiFlags(0x11), HiddenApiFlags(2)]
        );
        let mut it = h.class_flags(1).unwrap().skip(3);
        assert!(it.next().unwrap().is_err());
        assert!(HiddenApi::parse(&d[..3], 1, 2).is_err());
    }
}
