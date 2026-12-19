#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items
)]

use std::fs;

use super::*;
use crate::{Arsc, Axml, Manifest, bundle::Aab, manifest::write_lite_string};

fn sample(path: &str) -> Vec<u8> {
    fs::read(format!(
        "{}/tests/samples/{path}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn stored(zip: &Zip<'_>, name: &[u8]) -> Vec<u8> {
    let mut scratch = Vec::new();
    zip.read(&zip.by_name(name).unwrap(), &mut scratch, &Limits::NONE)
        .unwrap()
        .data
        .to_vec()
}

fn names<'a>(entries: impl Iterator<Item = Entry<'a>>) -> Vec<String> {
    entries.map(|e| e.name_str().into_owned()).collect()
}

/// An App Bundle's base module reads as the APK bundletool builds from it:
/// its entries by the APK's paths, its XML resources byte for byte as the
/// master split holds them, its manifest and table as binary documents.
#[test]
fn a_module_reads_as_the_apk_bundletool_builds() {
    let data = sample("bundle/app.aab");
    let zip = Zip::parse(&data, &Limits::NONE).unwrap();
    let bundle = Aab::parse(&zip).unwrap();
    let package = Package::module(bundle, bundle.base().unwrap());
    assert!(package.bundle_module().is_some());
    assert_eq!(package.root(), b"base/");
    assert_eq!(
        names(package.dex_entries()),
        ["base/dex/classes.dex".to_owned()]
    );
    assert_eq!(package.native_libraries().count(), 0);
    assert_eq!(
        package.resources_entry().unwrap().name(),
        b"base/resources.pb"
    );

    let set = sample("bundle/app.apks");
    let set = Zip::parse(&set, &Limits::NONE).unwrap();
    let master = stored(&set, b"splits/base-master.apk");
    let master = Zip::parse(&master, &Limits::NONE).unwrap();
    let mut compared = 0;
    for entry in master.entries() {
        let name = entry.name();
        if !(name.starts_with(b"res/") && name.ends_with(b".xml")) {
            continue;
        }
        // bundletool's own resource (the splits it names) is in no module.
        let Some(ours) = package.entry(name) else {
            assert_eq!(name, b"res/xml/splits0.xml");
            continue;
        };
        assert_eq!(&ours.name()[..5], b"base/");
        let mut scratch = Vec::new();
        let flat = package
            .read_xml(&ours, &mut scratch, &Limits::NONE)
            .unwrap();
        assert_eq!(flat, stored(&master, name), "{}", entry.name_str());
        compared += 1;
    }
    assert!(compared >= 3, "{compared}");
    // The baseline profile the bundle carries is the one bundletool packs.
    for (entry, path) in [
        (package.baseline_profile_entry(), BASELINE_ENTRY),
        (package.baseline_metadata_entry(), BASELINE_METADATA_ENTRY),
    ] {
        let mut scratch = Vec::new();
        let ours = package
            .read(&entry.unwrap(), &mut scratch, &Limits::NONE)
            .unwrap()
            .data
            .to_vec();
        assert_eq!(ours, stored(&master, path.as_bytes()), "{path}");
    }

    let mut scratch = Vec::new();
    let manifest = package
        .read_xml(
            &package.manifest_entry().unwrap(),
            &mut scratch,
            &Limits::NONE,
        )
        .unwrap();
    let document = Axml::parse(manifest, &Limits::NONE).unwrap();
    let manifest = Manifest::new(&document).unwrap();
    let mut name = String::new();
    write_lite_string(&manifest.package().unwrap(), &mut name).unwrap();
    assert_eq!(name, "org.dexscope.bundle");
    let mut scratch = Vec::new();
    let table = package
        .read_table(
            &package.resources_entry().unwrap(),
            &mut scratch,
            &Limits::NONE,
        )
        .unwrap();
    assert!(Arsc::parse(table, &Limits::NONE).unwrap().files().count() > 0);
}

/// An APK reads as it is stored.
#[test]
fn an_apk_reads_as_stored() {
    let data = sample("app/app.apk");
    let apk = Apk::parse(&data, &Limits::NONE).unwrap();
    let package = Package::apk(&apk);
    assert!(package.bundle_module().is_none());
    assert_eq!(package.root(), b"");
    assert_eq!(names(package.dex_entries()), names(apk.dex_entries()));
    let entry = package.manifest_entry().unwrap();
    let mut scratch = Vec::new();
    assert_eq!(
        package
            .read_xml(&entry, &mut scratch, &Limits::NONE)
            .unwrap(),
        stored(apk.zip(), b"AndroidManifest.xml")
    );
    assert_eq!(
        package.baseline_profile_entry().unwrap().name(),
        BASELINE_ENTRY.as_bytes()
    );
    assert_eq!(
        package.baseline_metadata_entry().unwrap().name(),
        BASELINE_METADATA_ENTRY.as_bytes()
    );
    assert_eq!(
        package.entry(b"resources.arsc").unwrap().name(),
        b"resources.arsc"
    );
}
