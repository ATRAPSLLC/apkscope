//! A package as Android installs it: an [`Apk`], or a module of an App Bundle
//! read as the APK bundletool builds from it.
//!
//! bundletool builds a module's APK with `aapt2 convert`: the manifest and
//! every XML resource are flattened from protobuf XML to binary XML (the
//! manifest in UTF-16, the rest in UTF-8), the table from `resources.pb` to
//! `resources.arsc`, and the module's `dex/`, `lib/`, `res/` and `assets/`
//! become the APK's. A [`Package`] names the entries either holds by the
//! path the APK gives them, and reads its XML and its table as the APK's
//! bytes: as stored in an APK, flattened ([`XmlNode::flatten`],
//! [`ProtoTable::flatten`]) from a module.
//!
//! Source: `tools/aapt2/cmd/Convert.cpp` (`Convert`, `SerializeXml` with
//! `utf16` true for `AndroidManifest.xml` only) at `android17-release`.

use crate::{
    apk::{Apk, DexEntries, NativeLibs},
    bundle::{Aab, Module},
    error::Result,
    limits::Limits,
    profile::{BASELINE_ENTRY, BASELINE_METADATA_ENTRY},
    proto::{ProtoTable, XmlNode},
    res::pool::Encoding,
    zip::{Data, Entry, Read, Zip},
};

/// An APK, or a module of an App Bundle read as the APK built from it.
#[derive(Debug, Clone, Copy)]
pub struct Package<'z, 'a> {
    /// The archive.
    zip: &'z Zip<'a>,
    /// What the archive is.
    form: Form<'z, 'a>,
}

/// What a [`Package`]'s archive is.
#[derive(Debug, Clone, Copy)]
enum Form<'z, 'a> {
    /// An APK.
    Apk(&'z Apk<'a>),
    /// A module of the App Bundle.
    Module(Aab<'z, 'a>, Module<'z, 'a>),
}

impl<'z, 'a> Package<'z, 'a> {
    /// The package `apk` is.
    pub fn apk(apk: &'z Apk<'a>) -> Self {
        Package {
            zip: apk.zip(),
            form: Form::Apk(apk),
        }
    }

    /// The package bundletool builds from `module` of `bundle`.
    pub fn module(bundle: Aab<'z, 'a>, module: Module<'z, 'a>) -> Self {
        Package {
            zip: module.zip(),
            form: Form::Module(bundle, module),
        }
    }

    /// Returns the archive.
    pub fn zip(&self) -> &'z Zip<'a> {
        self.zip
    }

    /// Returns the directory the package's paths are under in the archive:
    /// a module's (`base/`), empty for an APK.
    pub fn root(&self) -> &'a [u8] {
        match self.form {
            Form::Apk(_) => b"",
            Form::Module(_, module) => module.root(),
        }
    }

    /// Returns the module the package is built from, `None` for an APK.
    pub fn bundle_module(&self) -> Option<Module<'z, 'a>> {
        match self.form {
            Form::Apk(_) => None,
            Form::Module(_, module) => Some(module),
        }
    }

    /// Returns the manifest entry.
    pub fn manifest_entry(&self) -> Option<Entry<'a>> {
        match self.form {
            Form::Apk(apk) => apk.manifest_entry(),
            Form::Module(_, module) => Some(module.manifest()),
        }
    }

    /// Returns the resource table entry, if any: `resources.arsc`, or a
    /// module's `resources.pb`.
    pub fn resources_entry(&self) -> Option<Entry<'a>> {
        match self.form {
            Form::Apk(apk) => apk.resources_entry(),
            Form::Module(_, module) => module.resources(),
        }
    }

    /// Returns the DEX entries in the order ART loads them.
    pub fn dex_entries(&self) -> DexEntries<'z, 'a> {
        match self.form {
            Form::Apk(apk) => apk.dex_entries(),
            Form::Module(_, module) => module.dex_entries(),
        }
    }

    /// Returns the native libraries.
    pub fn native_libraries(&self) -> NativeLibs<'z, 'a> {
        match self.form {
            Form::Apk(apk) => apk.native_libraries(),
            Form::Module(_, module) => module.native_libraries(),
        }
    }

    /// Returns the entry the APK names `path` (`res/layout/main.xml`, as
    /// the resource table names files), the first of its name.
    pub fn entry(&self, path: &[u8]) -> Option<Entry<'a>> {
        match self.form {
            Form::Apk(_) => self.zip.by_name(path),
            Form::Module(_, module) => module.entry(path),
        }
    }

    /// Returns the baseline profile entry: the APK's
    /// [`BASELINE_ENTRY`], or the one the bundle carries for its base
    /// module.
    pub fn baseline_profile_entry(&self) -> Option<Entry<'a>> {
        match self.form {
            Form::Apk(_) => self.zip.by_name(BASELINE_ENTRY.as_bytes()),
            Form::Module(bundle, module) => module
                .is_base()
                .then(|| bundle.baseline_profile_entry())
                .flatten(),
        }
    }

    /// Returns the baseline profile metadata entry: the APK's
    /// [`BASELINE_METADATA_ENTRY`], or the one the bundle carries for its
    /// base module.
    pub fn baseline_metadata_entry(&self) -> Option<Entry<'a>> {
        match self.form {
            Form::Apk(_) => self.zip.by_name(BASELINE_METADATA_ENTRY.as_bytes()),
            Form::Module(bundle, module) => module
                .is_base()
                .then(|| bundle.baseline_metadata_entry())
                .flatten(),
        }
    }

    /// Reads an entry as it is stored (see [`Zip::read`]).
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

    /// Reads the XML document `entry` as the APK holds it: binary XML, as
    /// stored in an APK, flattened from a module's protobuf XML (UTF-16 for
    /// the manifest, UTF-8 for the rest).
    ///
    /// # Errors
    ///
    /// The errors of [`Zip::read`] and of [`XmlNode::flatten`].
    pub fn read_xml<'s>(
        &self,
        entry: &Entry<'a>,
        scratch: &'s mut Vec<u8>,
        limits: &Limits,
    ) -> Result<&'s [u8]>
    where
        'a: 's,
    {
        let manifest = self
            .manifest_entry()
            .is_some_and(|m| m.name() == entry.name());
        let encoding = if manifest {
            Encoding::Utf16
        } else {
            Encoding::Utf8
        };
        self.converted(entry, scratch, limits, |data| {
            XmlNode::parse(data).flatten(encoding, limits)
        })
    }

    /// Reads the resource table `entry` as the APK holds it:
    /// `resources.arsc` as stored, flattened from a module's
    /// `resources.pb`.
    ///
    /// # Errors
    ///
    /// The errors of [`Zip::read`] and of [`ProtoTable::flatten`].
    pub fn read_table<'s>(
        &self,
        entry: &Entry<'a>,
        scratch: &'s mut Vec<u8>,
        limits: &Limits,
    ) -> Result<&'s [u8]>
    where
        'a: 's,
    {
        self.converted(entry, scratch, limits, |data| {
            ProtoTable::parse(data).flatten(limits)
        })
    }

    /// Reads `entry`: as stored in an APK, through `convert` from a module,
    /// the result left in `scratch`.
    fn converted<'s>(
        &self,
        entry: &Entry<'a>,
        scratch: &'s mut Vec<u8>,
        limits: &Limits,
        convert: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<&'s [u8]>
    where
        'a: 's,
    {
        match self.form {
            Form::Apk(_) => Ok(match self.zip.read(entry, scratch, limits)?.data {
                Data::Stored(bytes) | Data::Inflated(bytes) => bytes,
            }),
            Form::Module(..) => {
                let mut raw = Vec::new();
                let converted = convert(&self.zip.read(entry, &mut raw, limits)?.data)?;
                *scratch = converted;
                Ok(scratch.as_slice())
            }
        }
    }
}

#[cfg(test)]
mod tests;
