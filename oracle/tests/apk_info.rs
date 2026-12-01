//! apkscope's manifest view against `apk-info` on every APK fixture with a
//! manifest (and the APK named by `APKSCOPE_REAL_APK`, when set): package,
//! version code and name, SDK levels and the permissions used.
//!
//! `apk-info` reads attributes by name, apkscope by resource id as the
//! platform does; the two agree on documents whose names are intact.

use std::path::{Path, PathBuf};

use apkscope::{
    Apk, Axml, Limits,
    axml::Attribute,
    manifest::{Manifest, NoTable, Read, Text, attr, write_lite_string},
};

fn apks(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n != "build") {
                apks(&p, out);
            }
        } else if p.extension().is_some_and(|x| x == "apk") {
            out.push(p);
        }
    }
}

fn text(a: Attribute<'_>) -> String {
    let mut s = String::new();
    write_lite_string(&a, &mut s).unwrap();
    s
}

/// Compares one archive; `None` when apkscope finds no manifest view.
fn compare(path: &Path) -> Option<usize> {
    let bytes = std::fs::read(path).unwrap();
    let ctx = path.display().to_string();
    let apk = Apk::parse(&bytes, &Limits::NONE).ok()?;
    let mut scratch = Vec::new();
    let manifest = apk.read(&apk.manifest_entry()?, &mut scratch, &Limits::NONE).ok()?.data.to_vec();
    let doc = Axml::parse(&manifest, &Limits::NONE).ok()?;
    let m = Manifest::new(&doc).ok()?;
    let theirs = apk_info::Apk::new(path).unwrap();
    assert_eq!(m.package().map(text), theirs.get_package_name(), "{ctx} package");
    let vc = match m.item().get(attr::VERSION_CODE, &NoTable).unwrap().get_integer() {
        Read::Value(v) => Some(v.to_string()),
        Read::Default => None,
        Read::Throws => panic!("{ctx} versionCode"),
    };
    assert_eq!(vc, theirs.get_version_code(), "{ctx} versionCode");
    if let Text::Pool(s) = m.item().get(attr::VERSION_NAME, &NoTable).unwrap().get_string() {
        assert_eq!(Some(s.to_string()), theirs.get_version_name(), "{ctx} versionName");
    }
    let min = m.min_sdk(&NoTable).unwrap().unwrap();
    assert_eq!(
        theirs.get_min_sdk_version().map_or(1, |s| s.parse().unwrap()),
        min,
        "{ctx} minSdk"
    );
    assert_eq!(theirs.get_target_sdk_version(), u32::try_from(m.target_sdk(&NoTable).unwrap().unwrap()).unwrap(), "{ctx} targetSdk");
    let mut ours: Vec<String> = m.uses_permissions().map(|p| text(p.unwrap().name().unwrap())).collect();
    let mut want: Vec<String> = theirs
        .get_permissions()
        .chain(theirs.get_permissions_sdk23())
        .map(str::to_owned)
        .collect();
    ours.sort();
    want.sort();
    assert_eq!(ours, want, "{ctx} permissions");
    Some(5 + ours.len())
}

#[test]
fn apkscope_agrees_with_apk_info() {
    let mut files = Vec::new();
    apks(&apkscope_oracle::samples(), &mut files);
    if let Ok(real) = std::env::var("APKSCOPE_REAL_APK") {
        files.push(PathBuf::from(real));
    }
    files.sort();
    let mut compared = 0;
    for f in &files {
        if let Some(n) = compare(f) {
            println!("{}: {n} facts equal", f.display());
            compared += 1;
        }
    }
    assert!(compared >= 5, "{compared}");
}
