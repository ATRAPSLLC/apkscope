//! App bundles and APK sets: archives that hold APKs, and the Android App
//! Bundle (AAB) that bundletool builds them from.
//!
//! | Kind | Index | Members |
//! |---|---|---|
//! | APK set (`.apks`, bundletool) | `toc.pb`, a `BuildApksResult` message | the `.apk` entries the index names |
//! | APKM (APKMirror) | `info.json` | the `.apk` entries at the root |
//! | XAPK (APKPure) | `manifest.json` | the `.apk` entries at the root, and `Android/obb/` expansions |
//!
//! A member's v4 signature is the `.idsig` entry beside it
//! ([`Bundle::v4_signature`]), read by [`V4Signature`](crate::sign::v4::V4Signature).
//!
//! [`Bundle::parse`] tells the kind by its index (in that order) and lists
//! the members; the index is read by [`Toc`], [`ApkmInfo`] and
//! [`XapkManifest`] from its bytes, which the caller reads from the
//! archive. JSON is read by a minimal reader for the few string fields
//! named here; the bytes stay available for a caller that needs more.
//!
//! An AAB ([`Aab`]) holds `BundleConfig.pb` and one directory per module,
//! each with `manifest/AndroidManifest.xml` (protobuf XML),
//! `resources.pb`, `dex/` and the rest of the module's files.
//!
//! Source: bundletool `src/main/proto/commands.proto` (`BuildApksResult`,
//! `Variant`, `ApkSet`, `ModuleMetadata`, `ApkDescription`,
//! `SplitApkMetadata`, `StandaloneApkMetadata`) at commit `586a43a4`. The
//! APKM and XAPK fields are those of the publishers' files.

use core::iter::FusedIterator;

use crate::{
    apk::{DexEntries, NativeLibs},
    error::Result,
    json::{JsonStr, JsonValue},
    limits::Limits,
    wire::{Field, Fields},
    zip::{Entry, Zip},
};

/// The index of an APK set.
pub const TOC: &str = "toc.pb";
/// The index of an APKM.
pub const APKM_INFO: &str = "info.json";
/// The index of an XAPK.
pub const XAPK_MANIFEST: &str = "manifest.json";
/// The configuration of an AAB.
pub const BUNDLE_CONFIG: &str = "BundleConfig.pb";
/// The baseline profile an AAB carries in its metadata, which bundletool
/// packs into the base APK at [`BASELINE_ENTRY`](crate::profile::BASELINE_ENTRY).
pub const BUNDLE_BASELINE: &str = "BUNDLE-METADATA/com.android.tools.build.profiles/baseline.prof";
/// The metadata of that profile, packed at
/// [`BASELINE_METADATA_ENTRY`](crate::profile::BASELINE_METADATA_ENTRY).
pub const BUNDLE_BASELINE_METADATA: &str =
    "BUNDLE-METADATA/com.android.tools.build.profiles/baseline.profm";
/// The name of the base module.
pub const BASE_MODULE: &[u8] = b"base";

/// The kind of an archive of APKs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BundleKind {
    /// A bundletool APK set (`toc.pb`).
    Apks,
    /// An APKM (`info.json`).
    Apkm,
    /// An XAPK (`manifest.json`).
    Xapk,
}

impl BundleKind {
    /// Returns the name of the kind's index entry.
    pub fn index(self) -> &'static str {
        match self {
            BundleKind::Apks => TOC,
            BundleKind::Apkm => APKM_INFO,
            BundleKind::Xapk => XAPK_MANIFEST,
        }
    }
}

/// An archive of APKs.
#[derive(Debug, Clone, Copy)]
pub struct Bundle<'z, 'a> {
    /// The archive.
    zip: &'z Zip<'a>,
    /// The kind.
    kind: BundleKind,
    /// The index entry.
    index: Entry<'a>,
}

impl<'z, 'a> Bundle<'z, 'a> {
    /// Returns the bundle `zip` is, or `None` if it holds no index or no
    /// `.apk` entry.
    pub fn parse(zip: &'z Zip<'a>) -> Option<Self> {
        let has_apk = zip.entries().any(|e| e.name().ends_with(b".apk"));
        if !has_apk {
            return None;
        }
        [BundleKind::Apks, BundleKind::Apkm, BundleKind::Xapk]
            .into_iter()
            .find_map(|kind| {
                zip.by_name(kind.index().as_bytes())
                    .map(|index| Bundle { zip, kind, index })
            })
    }

    /// Returns the kind.
    pub fn kind(&self) -> BundleKind {
        self.kind
    }

    /// Returns the index entry.
    pub fn index(&self) -> Entry<'a> {
        self.index
    }

    /// Returns the member APKs: every `.apk` entry of an APK set, the root
    /// `.apk` entries of an APKM or XAPK.
    pub fn members(&self) -> impl Iterator<Item = Entry<'a>> + use<'z, 'a> {
        let root_only = self.kind != BundleKind::Apks;
        self.zip.entries().filter(move |e| {
            e.name().ends_with(b".apk") && !(root_only && e.name().contains(&b'/'))
        })
    }

    /// Returns the APK Signature Scheme v4 file beside `member`: the entry
    /// named as it is with `.idsig` added, which an incremental install
    /// (`adb install-multiple --incremental`) reads beside each APK.
    pub fn v4_signature(&self, member: &Entry<'a>) -> Option<Entry<'a>> {
        let name = member.name();
        self.zip.entries().find(|e| {
            e.name()
                .strip_prefix(name)
                .is_some_and(|rest| rest == b".idsig")
        })
    }

    /// Returns the XAPK's expansion files (`Android/obb/` entries).
    pub fn expansions(&self) -> impl Iterator<Item = Entry<'a>> + use<'z, 'a> {
        let xapk = self.kind == BundleKind::Xapk;
        self.zip.entries().filter(move |e| {
            xapk && e.name().starts_with(b"Android/obb/") && !e.name().ends_with(b"/")
        })
    }
}

/// An APK set's index (`toc.pb`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Toc<'a> {
    /// The message.
    data: &'a [u8],
}

/// Returns the fields of `fields` with `number`.
fn numbered<'a>(
    fields: Fields<'a>,
    number: u32,
) -> impl Iterator<Item = Result<Field<'a>>> + use<'a> {
    fields.filter(move |f| f.as_ref().map_or(true, |f| f.number == number))
}

/// Returns the last field of `fields` with `number` (protobuf's rule for a
/// singular field).
fn last<'a>(fields: Fields<'a>, number: u32) -> Result<Option<Field<'a>>> {
    let mut found = None;
    for f in numbered(fields, number) {
        found = Some(f?);
    }
    Ok(found)
}

impl<'a> Toc<'a> {
    /// Returns the index read from its bytes.
    pub fn new(data: &'a [u8]) -> Self {
        Toc { data }
    }

    /// Returns the package name (`package_name`, field 4).
    ///
    /// # Errors
    ///
    /// The error of a field that does not read.
    pub fn package_name(&self) -> Result<Option<&'a [u8]>> {
        Ok(last(Fields::of(self.data), 4)?.and_then(|f| f.as_bytes()))
    }

    /// Returns the variants (`variant`, field 1).
    pub fn variants(&self) -> impl Iterator<Item = Result<Variant<'a>>> + use<'a> {
        numbered(Fields::of(self.data), 1).map(|f| {
            let f = f?;
            Ok(Variant {
                fields: f.message().unwrap_or(Fields::new(&[], 0, 0)),
            })
        })
    }
}

/// A variant of an APK set: the APKs for one range of devices.
#[derive(Debug, Clone)]
pub struct Variant<'a> {
    /// The message's fields.
    fields: Fields<'a>,
}

impl<'a> Variant<'a> {
    /// Returns the variant number (`variant_number`, field 3).
    ///
    /// # Errors
    ///
    /// The error of a field that does not read.
    pub fn number(&self) -> Result<u64> {
        Ok(last(self.fields.clone(), 3)?
            .and_then(|f| f.as_u64())
            .unwrap_or(0))
    }

    /// Returns the APK sets, one per module (`apk_set`, field 2).
    pub fn apk_sets(&self) -> impl Iterator<Item = Result<ApkSet<'a>>> + use<'a> {
        numbered(self.fields.clone(), 2).map(|f| {
            let f = f?;
            Ok(ApkSet {
                fields: f.message().unwrap_or(Fields::new(&[], 0, 0)),
            })
        })
    }
}

/// The APKs of one module in a variant.
#[derive(Debug, Clone)]
pub struct ApkSet<'a> {
    /// The message's fields.
    fields: Fields<'a>,
}

impl<'a> ApkSet<'a> {
    /// Returns the module's name (`module_metadata.name`, fields 1 and 1).
    ///
    /// # Errors
    ///
    /// The error of a field that does not read.
    pub fn module_name(&self) -> Result<Option<&'a [u8]>> {
        let Some(meta) = last(self.fields.clone(), 1)?.and_then(|f| f.message()) else {
            return Ok(None);
        };
        Ok(last(meta, 1)?.and_then(|f| f.as_bytes()))
    }

    /// Returns the APKs (`apk_description`, field 2).
    pub fn apks(&self) -> impl Iterator<Item = Result<ApkDescription<'a>>> + use<'a> {
        numbered(self.fields.clone(), 2).map(|f| {
            let f = f?;
            ApkDescription::read(f.message().unwrap_or(Fields::new(&[], 0, 0)))
        })
    }
}

/// How an APK of a set is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ApkRole {
    /// A split (`split_apk_metadata`, field 3).
    Split,
    /// A standalone APK (`standalone_apk_metadata`, field 4).
    Standalone,
    /// An instant app split (`instant_apk_metadata`, field 5).
    Instant,
    /// A system APK (`system_apk_metadata`, field 6).
    System,
    /// An asset slice (`asset_slice_metadata`, field 7).
    AssetSlice,
    /// An APEX (`apex_apk_metadata`, field 8).
    Apex,
    /// An archived APK (`archived_apk_metadata`, field 9).
    Archived,
}

/// One APK of a set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApkDescription<'a> {
    /// The path of the APK in the set (`path`, field 2).
    pub path: Option<&'a [u8]>,
    /// Its role.
    pub role: Option<ApkRole>,
    /// The split id of a split or standalone APK.
    pub split_id: Option<&'a [u8]>,
    /// Whether a split is the module's master split.
    pub master: bool,
}

impl<'a> ApkDescription<'a> {
    /// Reads a description from its fields.
    fn read(fields: Fields<'a>) -> Result<Self> {
        let mut d = ApkDescription {
            path: None,
            role: None,
            split_id: None,
            master: false,
        };
        for f in fields {
            let f = f?;
            let role = match f.number {
                2 => {
                    d.path = f.as_bytes();
                    continue;
                }
                3 => ApkRole::Split,
                4 => ApkRole::Standalone,
                5 => ApkRole::Instant,
                6 => ApkRole::System,
                7 => ApkRole::AssetSlice,
                8 => ApkRole::Apex,
                9 => ApkRole::Archived,
                _ => continue,
            };
            d.role = Some(role);
            d.split_id = None;
            d.master = false;
            let Some(meta) = f.message() else { continue };
            for m in meta {
                let m = m?;
                match (role, m.number) {
                    (ApkRole::Split | ApkRole::Instant | ApkRole::AssetSlice, 1)
                    | (ApkRole::Standalone, 3) => {
                        d.split_id = m.as_bytes();
                    }
                    (ApkRole::Split | ApkRole::Instant | ApkRole::AssetSlice, 2) => {
                        d.master = m.as_u64().is_some_and(|v| v != 0);
                    }
                    _ => {}
                }
            }
        }
        Ok(d)
    }
}

/// An APKM's index (`info.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApkmInfo<'a> {
    /// The JSON object.
    value: JsonValue<'a>,
    /// The most nested brackets.
    depth: u32,
}

impl<'a> ApkmInfo<'a> {
    /// Reads the index from its bytes.
    ///
    /// # Errors
    ///
    /// The JSON reader's errors; nesting is bounded by
    /// [`Limits::value_depth`].
    pub fn parse(data: &'a [u8], limits: &Limits) -> Result<Self> {
        Ok(ApkmInfo {
            value: JsonValue::parse(data, limits.value_depth)?,
            depth: limits.value_depth,
        })
    }

    /// Returns the text of member `key` (a string or a number).
    ///
    /// # Errors
    ///
    /// The JSON reader's errors.
    pub fn field(&self, key: &str) -> Result<Option<JsonStr<'a>>> {
        Ok(self.value.get(key, self.depth)?.map(|v| v.text()))
    }

    /// Returns the package name (`pname`).
    ///
    /// # Errors
    ///
    /// The JSON reader's errors.
    pub fn package_name(&self) -> Result<Option<JsonStr<'a>>> {
        self.field("pname")
    }

    /// Returns the version code (`versioncode`).
    ///
    /// # Errors
    ///
    /// The JSON reader's errors.
    pub fn version_code(&self) -> Result<Option<JsonStr<'a>>> {
        self.field("versioncode")
    }

    /// Returns the version name (`release_version`).
    ///
    /// # Errors
    ///
    /// The JSON reader's errors.
    pub fn version_name(&self) -> Result<Option<JsonStr<'a>>> {
        self.field("release_version")
    }
}

/// An XAPK's index (`manifest.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XapkManifest<'a> {
    /// The JSON object.
    value: JsonValue<'a>,
    /// The most nested brackets.
    depth: u32,
}

impl<'a> XapkManifest<'a> {
    /// Reads the index from its bytes.
    ///
    /// # Errors
    ///
    /// The JSON reader's errors; nesting is bounded by
    /// [`Limits::value_depth`].
    pub fn parse(data: &'a [u8], limits: &Limits) -> Result<Self> {
        Ok(XapkManifest {
            value: JsonValue::parse(data, limits.value_depth)?,
            depth: limits.value_depth,
        })
    }

    /// Returns the text of member `key` (a string or a number).
    ///
    /// # Errors
    ///
    /// The JSON reader's errors.
    pub fn field(&self, key: &str) -> Result<Option<JsonStr<'a>>> {
        Ok(self.value.get(key, self.depth)?.map(|v| v.text()))
    }

    /// Returns the package name (`package_name`).
    ///
    /// # Errors
    ///
    /// The JSON reader's errors.
    pub fn package_name(&self) -> Result<Option<JsonStr<'a>>> {
        self.field("package_name")
    }

    /// Returns the version code (`version_code`).
    ///
    /// # Errors
    ///
    /// The JSON reader's errors.
    pub fn version_code(&self) -> Result<Option<JsonStr<'a>>> {
        self.field("version_code")
    }

    /// Returns the version name (`version_name`).
    ///
    /// # Errors
    ///
    /// The JSON reader's errors.
    pub fn version_name(&self) -> Result<Option<JsonStr<'a>>> {
        self.field("version_name")
    }

    /// Returns the split APKs (`split_apks`: `file` and `id` each).
    ///
    /// # Errors
    ///
    /// The JSON reader's errors before the list.
    pub fn split_apks(&self) -> Result<impl Iterator<Item = Result<XapkSplit<'a>>> + use<'a>> {
        let depth = self.depth;
        let list = self.value.get("split_apks", depth)?;
        Ok(list
            .into_iter()
            .flat_map(move |l| l.items(depth))
            .map(move |item| {
                let item = item?;
                Ok(XapkSplit {
                    file: item.get("file", depth)?.map(|v| v.text()),
                    id: item.get("id", depth)?.map(|v| v.text()),
                })
            }))
    }
}

/// A split APK an XAPK names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XapkSplit<'a> {
    /// The member's file name (`file`).
    pub file: Option<JsonStr<'a>>,
    /// The split id (`id`).
    pub id: Option<JsonStr<'a>>,
}

/// An Android App Bundle.
#[derive(Debug, Clone, Copy)]
pub struct Aab<'z, 'a> {
    /// The archive.
    zip: &'z Zip<'a>,
}

impl<'z, 'a> Aab<'z, 'a> {
    /// Returns the bundle `zip` is, or `None` if it has no module (no
    /// `<module>/manifest/AndroidManifest.xml`).
    pub fn parse(zip: &'z Zip<'a>) -> Option<Self> {
        let aab = Aab { zip };
        aab.modules().next().is_some().then_some(aab)
    }

    /// Returns the configuration entry (`BundleConfig.pb`).
    pub fn config(&self) -> Option<Entry<'a>> {
        self.zip.by_name(BUNDLE_CONFIG.as_bytes())
    }

    /// Returns the baseline profile entry ([`BUNDLE_BASELINE`]), if any.
    pub fn baseline_profile_entry(&self) -> Option<Entry<'a>> {
        self.zip.by_name(BUNDLE_BASELINE.as_bytes())
    }

    /// Returns the baseline profile metadata entry
    /// ([`BUNDLE_BASELINE_METADATA`]), if any.
    pub fn baseline_metadata_entry(&self) -> Option<Entry<'a>> {
        self.zip.by_name(BUNDLE_BASELINE_METADATA.as_bytes())
    }

    /// Returns the base module ([`BASE_MODULE`]), if the bundle has one.
    pub fn base(&self) -> Option<Module<'z, 'a>> {
        self.modules().find(Module::is_base)
    }

    /// Returns the modules, in the order of their manifests in the central
    /// directory.
    pub fn modules(&self) -> Modules<'z, 'a> {
        Modules {
            zip: self.zip,
            next: 0,
        }
    }
}

/// The modules of an AAB.
#[derive(Debug, Clone)]
pub struct Modules<'z, 'a> {
    /// The archive.
    zip: &'z Zip<'a>,
    /// Index of the next entry to look at.
    next: usize,
}

/// The suffix of a module's manifest entry.
const MODULE_MANIFEST: &[u8] = b"/manifest/AndroidManifest.xml";

impl<'z, 'a> Iterator for Modules<'z, 'a> {
    type Item = Module<'z, 'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let entries = self.zip.entries().skip(self.next);
        for (i, e) in entries.enumerate() {
            let name = e.name();
            if let Some(module) = name
                .strip_suffix(MODULE_MANIFEST)
                .filter(|m| !m.is_empty() && !m.contains(&b'/'))
            {
                self.next = self.next.saturating_add(i).saturating_add(1);
                return Some(Module {
                    zip: self.zip,
                    name: module,
                    manifest: e,
                });
            }
        }
        self.next = usize::MAX;
        None
    }
}

impl FusedIterator for Modules<'_, '_> {}

/// A module of an AAB.
#[derive(Debug, Clone, Copy)]
pub struct Module<'z, 'a> {
    /// The archive.
    zip: &'z Zip<'a>,
    /// The module's name (its directory).
    name: &'a [u8],
    /// The manifest entry.
    manifest: Entry<'a>,
}

impl<'z, 'a> Module<'z, 'a> {
    /// Returns the module's name.
    pub fn name(&self) -> &'a [u8] {
        self.name
    }

    /// Returns the manifest entry (protobuf XML).
    pub fn manifest(&self) -> Entry<'a> {
        self.manifest
    }

    /// Returns whether the module is the base module ([`BASE_MODULE`]).
    pub fn is_base(&self) -> bool {
        self.name == BASE_MODULE
    }

    /// Returns the module's directory with its slash (`base/`).
    pub fn root(&self) -> &'a [u8] {
        let name: &'a [u8] = self.manifest.name();
        name.get(..self.name.len().saturating_add(1))
            .unwrap_or(self.name)
    }

    /// Returns the zip.
    pub fn zip(&self) -> &'z Zip<'a> {
        self.zip
    }

    /// Returns the entry of `path` inside the module (the first of its
    /// name).
    pub fn entry(&self, path: &[u8]) -> Option<Entry<'a>> {
        self.zip.by_name(&[self.root(), path].concat())
    }

    /// Returns the DEX entries in the order ART loads them, as bundletool
    /// names them in the APK: `dex/classes.dex`, `dex/classes2.dex`, ... up
    /// to the first missing name.
    pub fn dex_entries(&self) -> DexEntries<'z, 'a> {
        DexEntries::new(self.zip, self.root(), b"dex/")
    }

    /// Returns the native libraries: entries `lib/<abi>/<name>.so` in the
    /// module with no further directory.
    pub fn native_libraries(&self) -> NativeLibs<'z, 'a> {
        NativeLibs::new(self.zip, self.root())
    }

    /// Returns the resource table entry (`resources.pb`).
    pub fn resources(&self) -> Option<Entry<'a>> {
        self.entry(b"resources.pb")
    }

    /// Returns the DEX entries (`dex/*.dex`).
    pub fn dex(&self) -> impl Iterator<Item = Entry<'a>> + use<'z, 'a> {
        let name = self.name;
        self.zip.entries().filter(move |e| {
            e.name()
                .strip_prefix(name)
                .and_then(|r| r.strip_prefix(b"/dex/"))
                .is_some_and(|r| r.ends_with(b".dex") && !r.contains(&b'/'))
        })
    }

    /// Returns every entry of the module.
    pub fn entries(&self) -> impl Iterator<Item = Entry<'a>> + use<'z, 'a> {
        let name = self.name;
        self.zip.entries().filter(move |e| {
            e.name()
                .strip_prefix(name)
                .is_some_and(|r| r.starts_with(b"/"))
        })
    }
}

#[cfg(test)]
mod tests;
