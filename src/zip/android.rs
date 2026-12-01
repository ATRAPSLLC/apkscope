//! What each Android release does with an archive.
//!
//! Android's readers differ by release and by component, and the crate never
//! picks silently: the reader returns every entry and every fact; these
//! functions answer "what does release N do". Each rule names the source it
//! was read in, at every AOSP release tag from `android-5.0.0_r1` to
//! `android-16.0.0_r1` and at `android17-release` (`libziparchive`, in
//! `system/core` up to Android 11 and `system/libziparchive` from Android 12,
//! and `frameworks/base` `libs/androidfw`); releases below Android 5 (API 21)
//! were not studied and are answered as Android 5.
//!
//! | Rule | Releases | Source |
//! |---|---|---|
//! | Duplicate entry names: the archive is refused | 5 to 17 | `AddToHash` / `CdEntryMapZip32::AddToMap`, `kDuplicateEntry` |
//! | Bytes after the end record and its comment: refused | 5 to 17 | `FindCentralDirectoryInfo` / `MapCentralDirectory0`, "extraneous bytes" |
//! | An entry name that is not valid UTF-8 or holds NUL: refused | 6 to 17 | `IsValidEntryName` |
//! | No local header at offset 0 (a prefixed archive): refused | 9 to 17 | `ParseZipArchive`, "entry at offset == 0" |
//! | ZIP64 end records: read | 12 to 17 | `FindCentralDirectoryInfoForZip64` |
//! | A local name other than the central name: the entry is refused | 5 to 17 | `FindEntry`, "lfh name did not match" |
//! | Without a data descriptor (bit 3 clear in the local header), local sizes or CRC other than the central ones: the entry is refused | 5 to 17 | `FindEntry`, "size/crc32 mismatch" |
//! | A data descriptor that differs from the central record: the entry is refused | 9 to 17 (5 to 8 take the descriptor's values) | `ValidateDataDescriptor` / `UpdateEntryFromDataDescriptor` |
//! | The local method and the encryption flag | never read | `FindEntry` |
//! | An unknown method, extracted (DEX loading by ART, `libziparchive` extraction) | refused, 5 to 17 | `ExtractToWriter`; `art/libartbase/base/zip_archive.cc` (`IsUncompressed`) |
//! | An unknown method, resources and manifest (`libandroidfw`) | inflated 5 to 8; mapped as stored 9 to 17 | `AssetManager::openAssetFromZipLocked`; `ApkAssets` / `AssetsProvider` (`kCompressDeflated` else uncompressed) |

use crate::{
    platform::Platform,
    reader::{u32_at, u64_at},
};

use super::{
    Entry, Method, Zip,
    records::{DESCRIPTOR_SIGNATURE, FLAG_DATA_DESCRIPTOR, LOCAL_SIGNATURE},
};

/// The Android component that reads an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AndroidReader {
    /// `libandroidfw`: the manifest, the resource table, layouts and other
    /// resources.
    Resources,
    /// `libziparchive` extraction, as ART loads DEX files and the package
    /// manager extracts native libraries.
    Extraction,
}

/// What a reader does with an entry's method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EffectiveMethod {
    /// Reads the data as stored.
    Stored,
    /// Inflates the data.
    Deflated,
    /// Refuses the entry.
    Refused,
}

/// Why a release refuses an archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ArchiveRefusal {
    /// Two entries share a name.
    DuplicateName,
    /// Bytes follow the end record and its comment, or the last end record
    /// signature (the one Android takes) is not a record ending the file.
    TrailingData,
    /// An entry name is not valid UTF-8 or holds NUL.
    InvalidEntryName,
    /// The archive does not start with a local header.
    PrefixedArchive,
    /// The archive needs ZIP64, which the release does not read.
    Zip64,
    /// The central directory holds fewer records than the end record states.
    DirectoryTruncated,
    /// The central directory runs into the end record.
    DirectoryPastEnd,
    /// A local header offset lies at or past the central directory.
    LocalOffsetPastDirectory,
}

/// Why a release refuses an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryRefusal {
    /// The local header cannot be read or has no signature.
    LocalHeaderMissing,
    /// The local name differs from the central one.
    LocalNameDiffers,
    /// Without a data descriptor, the local sizes or CRC differ from the central ones.
    LocalSizesDiffer,
    /// The data descriptor differs from the central record.
    DescriptorDiffers,
    /// The data runs past the central directory.
    DataPastDirectory,
}

/// Returns what `reader` on `platform` does with `method` (see the table).
pub fn effective_method(
    method: Method,
    platform: Platform,
    reader: AndroidReader,
) -> EffectiveMethod {
    match (method, reader) {
        (Method::Stored, _) => EffectiveMethod::Stored,
        (Method::Deflated, _) => EffectiveMethod::Deflated,
        (Method::Other(_), AndroidReader::Extraction) => EffectiveMethod::Refused,
        (Method::Other(_), AndroidReader::Resources) => {
            if platform.at_least(28) {
                EffectiveMethod::Stored
            } else {
                EffectiveMethod::Deflated
            }
        }
    }
}

/// Returns whether `name` passes `IsValidEntryName`: UTF-8 sequences of up
/// to six bytes by their lead byte, no NUL, no continuation or `0xfe`/`0xff`
/// lead byte.
fn valid_entry_name(name: &[u8]) -> bool {
    let mut i = 0_usize;
    while let Some(&b) = name.get(i) {
        if b == 0 || b & 0xc0 == 0x80 || b & 0xfe == 0xfe {
            return false;
        }
        if b & 0x80 != 0 {
            let mut first = (b & 0x7f) << 1;
            while first & 0x80 != 0 {
                i = i.saturating_add(1);
                match name.get(i) {
                    Some(&c) if c & 0xc0 == 0x80 => {}
                    _ => return false,
                }
                first = (first & 0x7f) << 1;
            }
        }
        i = i.saturating_add(1);
    }
    true
}

/// Returns the first reason `platform` refuses the archive (see the table).
pub fn archive_refusal(zip: &Zip<'_>, platform: Platform) -> Option<ArchiveRefusal> {
    let eocd = zip.eocd();
    let end = eocd
        .offset()
        .saturating_add(22)
        .saturating_add(usize::from(eocd.comment_len()));
    if end != zip.data().len() || zip.last_eocd_signature() != eocd.offset() {
        return Some(ArchiveRefusal::TrailingData);
    }
    if eocd.wants_zip64() && !platform.at_least(31) {
        return Some(ArchiveRefusal::Zip64);
    }
    let declared = match zip.eocd64() {
        Some(r) if platform.at_least(31) => r.records(),
        _ => u64::from(eocd.records()),
    };
    if (zip.len() as u64) < declared {
        return Some(ArchiveRefusal::DirectoryTruncated);
    }
    if zip.directory().end > eocd.offset() {
        return Some(ArchiveRefusal::DirectoryPastEnd);
    }
    let cd = zip.directory().start as u64;
    if zip.entries().any(|e| e.local_offset() >= cd) {
        return Some(ArchiveRefusal::LocalOffsetPastDirectory);
    }
    if platform.at_least(23) && zip.entries().any(|e| !valid_entry_name(e.name())) {
        return Some(ArchiveRefusal::InvalidEntryName);
    }
    if zip.entries().any(|e| e.duplicate_rank() > 0) {
        return Some(ArchiveRefusal::DuplicateName);
    }
    if platform.at_least(28) && !zip.is_empty() && u32_at(zip.data(), 0) != Some(LOCAL_SIGNATURE) {
        return Some(ArchiveRefusal::PrefixedArchive);
    }
    None
}

/// Returns the first reason `platform` refuses the entry (see the table).
pub fn entry_refusal(entry: &Entry<'_>, platform: Platform) -> Option<EntryRefusal> {
    let Ok(local) = entry.local() else {
        return Some(EntryRefusal::LocalHeaderMissing);
    };
    if entry.local_name() != Some(entry.name()) {
        return Some(EntryRefusal::LocalNameDiffers);
    }
    let descriptor = local.flags() & FLAG_DATA_DESCRIPTOR != 0;
    if !descriptor
        && (entry.local_sizes() != Some((entry.compressed_size(), entry.uncompressed_size()))
            || local.crc32() != entry.crc32())
    {
        return Some(EntryRefusal::LocalSizesDiffer);
    }
    let Ok(range) = entry.data_range() else {
        return Some(EntryRefusal::DataPastDirectory);
    };
    if descriptor && platform.at_least(28) && !descriptor_matches(entry, range.end) {
        return Some(EntryRefusal::DescriptorDiffers);
    }
    None
}

/// Returns whether the data descriptor after the data (at `at`) equals the
/// central CRC and sizes, as `ValidateDataDescriptor` reads it.
fn descriptor_matches(entry: &Entry<'_>, at: usize) -> bool {
    let data = entry.data.0;
    let at = if u32_at(data, at) == Some(DESCRIPTOR_SIGNATURE) {
        at.saturating_add(4)
    } else {
        at
    };
    let wide = entry.compressed_size() >= u64::from(u32::MAX)
        || entry.uncompressed_size() >= u64::from(u32::MAX);
    let crc = u32_at(data, at);
    let (csize, usize_) = if wide {
        (
            u64_at(data, at.saturating_add(4)),
            u64_at(data, at.saturating_add(12)),
        )
    } else {
        (
            u32_at(data, at.saturating_add(4)).map(u64::from),
            u32_at(data, at.saturating_add(8)).map(u64::from),
        )
    };
    crc == Some(entry.crc32())
        && csize == Some(entry.compressed_size())
        && usize_ == Some(entry.uncompressed_size())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_names_as_android_checks_them() {
        assert!(valid_entry_name(b"classes.dex"));
        assert!(valid_entry_name("res/é€😀".as_bytes()));
        assert!(!valid_entry_name(b"a\0b"));
        assert!(!valid_entry_name(b"\x80"));
        assert!(!valid_entry_name(b"\xc3"));
        assert!(!valid_entry_name(b"\xfe"));
        assert!(!valid_entry_name(b"\xe2\x82"));
    }

    #[test]
    fn methods_by_release_and_reader() {
        let other = Method::Other(99);
        let r = AndroidReader::Resources;
        let x = AndroidReader::Extraction;
        assert_eq!(
            effective_method(other, Platform::api(27), r),
            EffectiveMethod::Deflated
        );
        assert_eq!(
            effective_method(other, Platform::api(28), r),
            EffectiveMethod::Stored
        );
        assert_eq!(
            effective_method(other, Platform::LATEST, x),
            EffectiveMethod::Refused
        );
        assert_eq!(
            effective_method(Method::Stored, Platform::api(21), x),
            EffectiveMethod::Stored
        );
        assert_eq!(
            effective_method(Method::Deflated, Platform::api(21), r),
            EffectiveMethod::Deflated
        );
    }
}
