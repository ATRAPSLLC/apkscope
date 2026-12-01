//! The bundle readers against bundletool and `unzip` on the fixtures of
//! `tests/samples/bundle/`: the APK set's members equal its `.apk` entries
//! and its `toc.pb` paths, and bundletool's selections for two devices are
//! among them; the AAB's modules and their entries; the XAPK's and APKM's
//! index fields equal the ones written, and their members.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items
)]

use std::{collections::BTreeSet, path::PathBuf};

use apkscope::{
    Limits, Zip,
    bundle::{Aab, ApkRole, ApkmInfo, Bundle, BundleKind, Toc, XapkManifest},
};

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/samples/bundle")
}

fn lines(name: &str) -> Vec<String> {
    std::fs::read_to_string(dir().join(name))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn names<'a>(it: impl Iterator<Item = apkscope::zip::Entry<'a>>) -> BTreeSet<String> {
    it.map(|e| String::from_utf8(e.name().to_vec()).unwrap())
        .collect()
}

#[test]
fn apk_set_equals_bundletool() {
    let data = std::fs::read(dir().join("app.apks")).unwrap();
    let zip = Zip::parse(&data, &Limits::NONE).unwrap();
    let b = Bundle::parse(&zip).unwrap();
    assert_eq!(b.kind(), BundleKind::Apks);
    let members = names(b.members());
    let listed: BTreeSet<String> = lines("app.apks.unzip.txt")
        .into_iter()
        .filter(|l| l.ends_with(".apk"))
        .collect();
    assert_eq!(members, listed);
    let mut scratch = Vec::new();
    let toc_bytes = zip
        .read(&b.index(), &mut scratch, &Limits::NONE)
        .unwrap()
        .data
        .to_vec();
    let toc = Toc::new(&toc_bytes);
    assert_eq!(
        toc.package_name().unwrap(),
        Some(&b"org.dexscope.bundle"[..])
    );
    let mut paths = BTreeSet::new();
    let mut variants = 0;
    for v in toc.variants() {
        let v = v.unwrap();
        variants += 1;
        let mut masters = 0;
        for set in v.apk_sets() {
            let set = set.unwrap();
            assert_eq!(set.module_name().unwrap(), Some(&b"base"[..]));
            for apk in set.apks() {
                let apk = apk.unwrap();
                assert_eq!(apk.role, Some(ApkRole::Split));
                masters += usize::from(apk.master);
                paths.insert(String::from_utf8(apk.path.unwrap().to_vec()).unwrap());
            }
        }
        assert_eq!(masters, 1);
    }
    assert_eq!(variants, 3);
    assert_eq!(paths, members);
    // What bundletool extracts for a device is among the indexed APKs.
    for sdk in [21, 34] {
        let picked = lines(&format!("app.apks.extract-{sdk}.txt"));
        assert!(!picked.is_empty());
        for p in picked {
            assert!(paths.contains(&format!("splits/{p}")), "{sdk}: {p}");
        }
    }
}

#[test]
fn aab_modules_equal_its_entries() {
    let data = std::fs::read(dir().join("app.aab")).unwrap();
    let zip = Zip::parse(&data, &Limits::NONE).unwrap();
    assert!(Bundle::parse(&zip).is_none());
    let aab = Aab::parse(&zip).unwrap();
    assert!(aab.config().is_some());
    let modules: Vec<_> = aab.modules().collect();
    assert_eq!(modules.len(), 1);
    let base = modules[0];
    assert_eq!(base.name(), b"base");
    assert_eq!(base.manifest().name(), b"base/manifest/AndroidManifest.xml");
    assert_eq!(base.resources().unwrap().name(), b"base/resources.pb");
    assert_eq!(
        names(base.dex()),
        BTreeSet::from(["base/dex/classes.dex".to_owned()])
    );
    let listed: BTreeSet<String> = lines("app.aab.unzip.txt")
        .into_iter()
        .filter(|l| l.starts_with("base/"))
        .collect();
    assert_eq!(names(base.entries()), listed);
    // bundletool's dump names the package the module's manifest holds.
    assert!(
        lines("app.aab.manifest.txt")
            .iter()
            .any(|l| l.contains("package=\"org.dexscope.bundle\""))
    );
}

/// The fields indexes.py wrote for an archive.
fn fields(name: &str) -> Vec<(String, String)> {
    lines(&format!("{name}.fields.txt"))
        .into_iter()
        .map(|l| {
            let (k, v) = l.split_once('=').unwrap();
            (k.to_owned(), v.to_owned())
        })
        .collect()
}

fn field(f: &[(String, String)], key: &str) -> Vec<String> {
    f.iter()
        .filter(|(k, _)| k == key)
        .map(|(_, v)| v.clone())
        .collect()
}

#[test]
fn xapk_and_apkm_indexes() {
    let limits = Limits::NONE.with_value_depth(16);
    for (name, kind) in [
        ("app.xapk", BundleKind::Xapk),
        ("app.apkm", BundleKind::Apkm),
    ] {
        let data = std::fs::read(dir().join(name)).unwrap();
        let zip = Zip::parse(&data, &Limits::NONE).unwrap();
        let b = Bundle::parse(&zip).unwrap();
        assert_eq!(b.kind(), kind, "{name}");
        let want = fields(name);
        assert_eq!(
            names(b.members()),
            field(&want, "member").into_iter().collect(),
            "{name}"
        );
        assert_eq!(
            names(b.expansions()),
            field(&want, "expansion").into_iter().collect(),
            "{name}"
        );
        let mut scratch = Vec::new();
        let index = zip
            .read(&b.index(), &mut scratch, &Limits::NONE)
            .unwrap()
            .data
            .to_vec();
        let (pkg, vc, vn) = match kind {
            BundleKind::Xapk => {
                let m = XapkManifest::parse(&index, &limits).unwrap();
                let files: BTreeSet<String> = m
                    .split_apks()
                    .unwrap()
                    .map(|s| s.unwrap().file.unwrap().to_string())
                    .collect();
                assert_eq!(files, field(&want, "member").into_iter().collect());
                (
                    m.package_name().unwrap(),
                    m.version_code().unwrap(),
                    m.version_name().unwrap(),
                )
            }
            _ => {
                let i = ApkmInfo::parse(&index, &limits).unwrap();
                (
                    i.package_name().unwrap(),
                    i.version_code().unwrap(),
                    i.version_name().unwrap(),
                )
            }
        };
        assert_eq!(
            pkg.unwrap().to_string(),
            field(&want, "package_name")[0],
            "{name}"
        );
        assert_eq!(
            vc.unwrap().to_string(),
            field(&want, "version_code")[0],
            "{name}"
        );
        assert_eq!(
            vn.unwrap().to_string(),
            field(&want, "version_name")[0],
            "{name}"
        );
    }
}
