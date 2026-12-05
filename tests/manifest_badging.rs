//! The manifest view against `aapt2 dump badging`: package name, version
//! code and name, SDK levels, permissions used, and the launchable
//! activity, for every APK fixture with a badging listing (and the archives
//! named by `APKSCOPE_REAL_ARSC`, when set).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items
)]

use std::path::{Path, PathBuf};

use apkscope::{
    Apk, Axml, Limits, Platform,
    arsc::{Arsc, config::Config},
    manifest::{ComponentKind, Manifest, NoTable, Read, TableResolver, attr, write_lite_string},
};

fn listed(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n != "build") {
                listed(&p, out);
            }
        } else if p.to_string_lossy().ends_with(".badging.txt") {
            out.push(p);
        }
    }
}

fn text(a: apkscope::axml::Attribute<'_>) -> String {
    let mut s = String::new();
    write_lite_string(&a, &mut s).unwrap();
    s
}

/// The value of `key='...'` on a badging line.
fn field<'s>(line: &'s str, key: &str) -> Option<&'s str> {
    let at = line.find(&format!("{key}='"))? + key.len() + 2;
    let rest = &line[at..];
    Some(&rest[..rest.find('\'')?])
}

/// Checks one archive against its listing; returns the lines compared.
fn check(listing: &Path) -> usize {
    let archive = PathBuf::from(
        listing
            .to_string_lossy()
            .strip_suffix(".badging.txt")
            .unwrap(),
    );
    let bytes = std::fs::read(&archive).unwrap();
    let apk = Apk::parse(&bytes, &Limits::NONE).unwrap();
    let mut scratch = Vec::new();
    let manifest = apk
        .read(&apk.manifest_entry().unwrap(), &mut scratch, &Limits::NONE)
        .unwrap()
        .data
        .to_vec();
    let doc = Axml::parse(&manifest, &Limits::NONE).unwrap();
    let m = Manifest::new(&doc).unwrap();
    let name = archive.display().to_string();
    // Every archive here installs: no release refuses its manifest.
    let mut table_bytes = Vec::new();
    if let Some(entry) = apk.resources_entry() {
        table_bytes = apk
            .read(&entry, &mut Vec::new(), &Limits::NONE)
            .unwrap()
            .data
            .to_vec();
    }
    let arsc = (!table_bytes.is_empty()).then(|| Arsc::parse(&table_bytes, &Limits::NONE).unwrap());
    let config = Config::default();
    for api in [21, 29, 30, 31, 37] {
        let refusal = match &arsc {
            Some(table) => m.android_refusal(
                Platform::api(api),
                &TableResolver {
                    table,
                    config: &config,
                },
            ),
            None => m.android_refusal(Platform::api(api), &NoTable),
        };
        let min = m.min_sdk(&NoTable).unwrap().unwrap_or(0);
        if api >= u32::try_from(min).unwrap_or(0) {
            assert_eq!(refusal.unwrap(), None, "{name} on {api}");
        }
    }
    let lines = std::fs::read_to_string(listing).unwrap();
    let mut compared = 0;
    let mut permissions = Vec::new();
    for line in lines.lines() {
        if let Some(rest) = line.strip_prefix("package: ") {
            assert_eq!(
                field(rest, "name"),
                m.package().map(text).as_deref(),
                "{name}"
            );
            if let Some(vc) = field(rest, "versionCode").filter(|v| !v.is_empty()) {
                assert_eq!(
                    m.item()
                        .get(attr::VERSION_CODE, &NoTable)
                        .unwrap()
                        .get_integer(),
                    Read::Value(vc.parse().unwrap()),
                    "{name}"
                );
            }
            if let Some(vn) = field(rest, "versionName").filter(|v| !v.is_empty()) {
                assert_eq!(m.version_name().map(text).as_deref(), Some(vn), "{name}");
            }
            compared += 1;
        } else if let Some(v) = line
            .strip_prefix("minSdkVersion:'")
            .or_else(|| line.strip_prefix("sdkVersion:'"))
        {
            assert_eq!(
                m.min_sdk(&NoTable).unwrap(),
                Some(v.trim_end_matches('\'').parse().unwrap()),
                "{name}"
            );
            compared += 1;
        } else if let Some(v) = line.strip_prefix("targetSdkVersion:'") {
            assert_eq!(
                m.target_sdk(&NoTable).unwrap(),
                Some(v.trim_end_matches('\'').parse().unwrap()),
                "{name}"
            );
            compared += 1;
        } else if let Some(rest) = line.strip_prefix("uses-permission: ") {
            permissions.push(("uses-permission", field(rest, "name").unwrap().to_owned()));
        } else if let Some(rest) = line.strip_prefix("uses-permission-sdk-23: ") {
            permissions.push((
                "uses-permission-sdk-23",
                field(rest, "name").unwrap().to_owned(),
            ));
        } else if let Some(rest) = line.strip_prefix("launchable-activity: ") {
            let want = field(rest, "name").unwrap();
            let app = m.application().unwrap().unwrap();
            let mut found = None;
            for c in app.components() {
                let c = c.unwrap();
                if !matches!(
                    c.kind(),
                    ComponentKind::Activity | ComponentKind::ActivityAlias
                ) {
                    continue;
                }
                let launchable = c.intent_filters().any(|f| {
                    let f = f.unwrap();
                    f.actions()
                        .any(|a| text(a.unwrap()) == "android.intent.action.MAIN")
                        && f.categories()
                            .any(|a| text(a.unwrap()) == "android.intent.category.LAUNCHER")
                });
                if launchable {
                    let mut class = String::new();
                    c.write_class_name(&NoTable, &mut class).unwrap();
                    found = Some(class);
                    break;
                }
            }
            assert_eq!(found.as_deref(), Some(want), "{name}");
            compared += 1;
        }
    }
    // Badging lists each element under its own key; `uses-permission-sdk-m`
    // is the older spelling of `uses-permission-sdk-23`.
    let ours: Vec<(&str, String)> = m
        .uses_permissions()
        .map(|p| {
            let p = p.unwrap();
            let tag = p.element.name().unwrap();
            let kind = if tag.eq_str("uses-permission") {
                "uses-permission"
            } else {
                "uses-permission-sdk-23"
            };
            (kind, text(p.name().unwrap()))
        })
        .collect();
    let mut sorted_ours = ours.clone();
    sorted_ours.sort();
    sorted_ours.dedup();
    let mut sorted_want = permissions.clone();
    sorted_want.sort();
    sorted_want.dedup();
    assert_eq!(sorted_ours, sorted_want, "{name}");
    compared + permissions.len()
}

#[test]
fn fixtures_equal_badging() {
    let mut listings = Vec::new();
    listed(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/samples"),
        &mut listings,
    );
    listings.sort();
    assert!(listings.len() >= 5, "{listings:?}");
    for l in &listings {
        assert!(check(l) >= 3, "{}", l.display());
    }
}

#[test]
#[ignore = "reads APKSCOPE_REAL_ARSC"]
fn real_archives_equal_badging() {
    let Ok(dir) = std::env::var("APKSCOPE_REAL_ARSC") else {
        return;
    };
    let mut listings = Vec::new();
    listed(Path::new(&dir), &mut listings);
    for l in &listings {
        println!("{}: {} lines equal", l.display(), check(l));
    }
}
