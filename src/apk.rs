//! APK packages: a [`Zip`] and the entries Android gives a meaning.
//!
//! [`Apk`] owns no decoded data; it locates the manifest, the resource table,
//! the DEX files in the order ART loads them, the native libraries and the
//! baseline profile, and
//! reads entries through [`Zip::read`] into a buffer the caller owns.
//!
//! Sources: `art/libdexfile/dex/dex_file_loader.cc` (`OpenAll`: `classes.dex`,
//! then `classes2.dex`, `classes3.dex` and on, until a name is missing;
//! `GetMultiDexClassesDexName`), and the APK layout of the Android SDK
//! (`AndroidManifest.xml`, `resources.arsc`, `lib/<abi>/<name>.so`).

use core::iter::FusedIterator;

use crate::{
    error::{Error, Result},
    limits::Limits,
    profile::{BASELINE_ENTRY, BASELINE_METADATA_ENTRY},
    zip::{Entry, Read, Zip},
};

/// The manifest's entry name.
pub const MANIFEST: &[u8] = b"AndroidManifest.xml";
/// The resource table's entry name.
pub const RESOURCES: &[u8] = b"resources.arsc";

/// An APK: its archive and its known entries.
#[derive(Debug, Clone)]
pub struct Apk<'a> {
    /// The archive.
    zip: Zip<'a>,
}

impl<'a> Apk<'a> {
    /// Reads the archive in `data` as an APK.
    ///
    /// # Errors
    ///
    /// The errors of [`Zip::parse`]; [`Error::NotFound`] without an
    /// `AndroidManifest.xml` entry.
    pub fn parse(data: &'a [u8], limits: &Limits) -> Result<Self> {
        let zip = Zip::parse(data, limits)?;
        if zip.by_name(MANIFEST).is_none() {
            return Err(Error::NotFound {
                what: "apk AndroidManifest.xml",
            });
        }
        Ok(Apk { zip })
    }

    /// Returns whether `data` is a ZIP archive with an `AndroidManifest.xml`.
    pub fn is_apk(data: &'a [u8], limits: &Limits) -> bool {
        Self::parse(data, limits).is_ok()
    }

    /// Returns the archive.
    pub fn zip(&self) -> &Zip<'a> {
        &self.zip
    }

    /// Returns the manifest entry (the first of its name).
    pub fn manifest_entry(&self) -> Option<Entry<'a>> {
        self.zip.by_name(MANIFEST)
    }

    /// Returns the resource table entry, if any.
    pub fn resources_entry(&self) -> Option<Entry<'a>> {
        self.zip.by_name(RESOURCES)
    }

    /// Returns the baseline profile entry ([`BASELINE_ENTRY`]), if any.
    pub fn baseline_profile_entry(&self) -> Option<Entry<'a>> {
        self.zip.by_name(BASELINE_ENTRY.as_bytes())
    }

    /// Returns the baseline profile metadata entry
    /// ([`BASELINE_METADATA_ENTRY`]), if any.
    pub fn baseline_metadata_entry(&self) -> Option<Entry<'a>> {
        self.zip.by_name(BASELINE_METADATA_ENTRY.as_bytes())
    }

    /// Returns the DEX entries in the order ART loads them: `classes.dex`,
    /// `classes2.dex`, `classes3.dex`, ... up to the first missing name.
    pub fn dex_entries(&self) -> DexEntries<'_, 'a> {
        DexEntries::new(&self.zip, b"", b"")
    }

    /// Returns the native libraries: entries `lib/<abi>/<name>.so` with no
    /// further directory.
    pub fn native_libraries(&self) -> NativeLibs<'_, 'a> {
        NativeLibs::new(&self.zip, b"")
    }

    /// Reads an entry (see [`Zip::read`]).
    ///
    /// # Errors
    ///
    /// The errors of [`Zip::read`].
    pub fn read<'s>(
        &self,
        entry: &Entry<'a>,
        scratch: &'s mut Vec<u8>,
        limits: &Limits,
    ) -> Result<Read<'a, 's>> {
        self.zip.read(entry, scratch, limits)
    }
}

/// The DEX entries of an [`Apk`], or of a module of an App Bundle, in load
/// order.
#[derive(Debug, Clone)]
pub struct DexEntries<'z, 'a> {
    /// The archive.
    zip: &'z Zip<'a>,
    /// The root the names are under (`base/`), empty for an APK.
    root: &'z [u8],
    /// The directory under it the names are in (`dex/`), empty for an APK.
    dir: &'static [u8],
    /// The number of the next name (1 for `classes.dex`).
    next: u32,
}

impl<'z, 'a> DexEntries<'z, 'a> {
    /// The DEX entries of `zip` named in `dir` under `root`.
    pub fn new(zip: &'z Zip<'a>, root: &'z [u8], dir: &'static [u8]) -> Self {
        DexEntries {
            zip,
            root,
            dir,
            next: 1,
        }
    }
}

impl<'a> Iterator for DexEntries<'_, 'a> {
    type Item = Entry<'a>;

    fn next(&mut self) -> Option<Entry<'a>> {
        let mut name = [0_u8; 24];
        let len = dex_name(self.next, &mut name);
        let mut path = [self.root, self.dir].concat();
        path.extend_from_slice(name.get(..len)?);
        let entry = self.zip.by_name(&path)?;
        self.next = self.next.checked_add(1)?;
        Some(entry)
    }
}

impl FusedIterator for DexEntries<'_, '_> {}

/// Writes the name of DEX file `n` (1 for `classes.dex`, 2 for
/// `classes2.dex`) into `out` and returns its length.
fn dex_name(n: u32, out: &mut [u8; 24]) -> usize {
    let mut digits = [0_u8; 10];
    let mut len = 0_usize;
    if n > 1 {
        let mut v = n;
        while v > 0 {
            if let Some(d) = digits.get_mut(len) {
                *d = b'0'.wrapping_add((v % 10) as u8);
            }
            v /= 10;
            len = len.saturating_add(1);
        }
    }
    let mut pos = 0_usize;
    let mut put = |b: u8| {
        if let Some(slot) = out.get_mut(pos) {
            *slot = b;
            pos = pos.saturating_add(1);
        }
    };
    b"classes".iter().for_each(|&b| put(b));
    for &d in digits.iter().take(len).rev() {
        put(d);
    }
    b".dex".iter().for_each(|&b| put(b));
    pos
}

/// The native libraries of an [`Apk`], or of a module of an App Bundle:
/// entries `lib/<abi>/<name>.so` under its root, with no further directory.
#[derive(Debug, Clone)]
pub struct NativeLibs<'z, 'a> {
    /// The archive.
    zip: &'z Zip<'a>,
    /// The root the `lib/` directory is in (`base/`), empty for an APK.
    root: &'z [u8],
    /// The position of the next entry to look at.
    next: usize,
}

impl<'z, 'a> NativeLibs<'z, 'a> {
    /// The native libraries of `zip` under `root`.
    pub fn new(zip: &'z Zip<'a>, root: &'z [u8]) -> Self {
        NativeLibs { zip, root, next: 0 }
    }
}

impl<'a> Iterator for NativeLibs<'_, 'a> {
    type Item = NativeLib<'a>;

    fn next(&mut self) -> Option<NativeLib<'a>> {
        while let Some(entry) = self.zip.entry(self.next) {
            self.next = self.next.saturating_add(1);
            let name: &'a [u8] = entry.name();
            let Some(rest) = name
                .strip_prefix(self.root)
                .and_then(|rest| rest.strip_prefix(b"lib/"))
            else {
                continue;
            };
            let Some(slash) = rest.iter().position(|&b| b == b'/') else {
                continue;
            };
            let (abi, file) = rest.split_at(slash);
            let file = file.get(1..).unwrap_or_default();
            if !abi.is_empty() && file.ends_with(b".so") && !file.contains(&b'/') {
                return Some(NativeLib {
                    abi,
                    name: file,
                    entry,
                });
            }
        }
        None
    }
}

impl FusedIterator for NativeLibs<'_, '_> {}

/// A native library entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativeLib<'a> {
    /// The ABI directory (`arm64-v8a`).
    pub abi: &'a [u8],
    /// The file name (`libfoo.so`).
    pub name: &'a [u8],
    /// The entry.
    pub entry: Entry<'a>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(n: u32) -> Vec<u8> {
        let mut out = [0_u8; 24];
        let len = dex_name(n, &mut out);
        out[..len].to_vec()
    }

    #[test]
    fn dex_names_in_load_order() {
        assert_eq!(name(1), b"classes.dex");
        assert_eq!(name(2), b"classes2.dex");
        assert_eq!(name(10), b"classes10.dex");
        assert_eq!(name(u32::MAX), b"classes4294967295.dex");
    }

    #[test]
    fn hello_apk_entries() {
        let data = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/samples/hello/hello.apk"
        ))
        .unwrap();
        let apk = Apk::parse(&data, &Limits::NONE).unwrap();
        assert!(Apk::is_apk(&data, &Limits::NONE));
        assert_eq!(apk.dex_entries().count(), 1);
        assert!(apk.resources_entry().is_none());
        assert_eq!(apk.native_libraries().count(), 0);
        let m = apk.manifest_entry().unwrap();
        let mut scratch = Vec::new();
        let read = apk.read(&m, &mut scratch, &Limits::NONE).unwrap();
        assert!(read.crc_matches);
        assert_eq!(&read.data[..4], &[3, 0, 8, 0]);
        let dex = apk.dex_entries().next().unwrap();
        let bytes = apk.read(&dex, &mut scratch, &Limits::NONE).unwrap();
        assert!(crate::dex::Dex::parse(&bytes.data).is_ok());
        assert!(!Apk::is_apk(
            b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
            &Limits::NONE
        ));
    }
}
