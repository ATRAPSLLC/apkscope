//! ART profiles against the data androidx's ProfileTranscoder wrote
//! (`tests/samples/profile/`): the baseline profile (010), the device
//! profile (015) and the `.dm` holding it give every dex file's key,
//! checksum, counts, classes and each method's flags as listed; the
//! metadata (`.profm`, which androidx's reader accepted) gives each dex
//! file's key, type count and classes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items
)]

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use apkscope::{
    Apk, Limits, Zip,
    profile::{DM_ENTRY, Profile, ProfileMetadata, ProfileVersion},
};

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/samples/profile")
}

struct Want {
    keys: (String, String),
    checksum: u32,
    methods: u32,
    types: u32,
    classes: Vec<u32>,
    flags: BTreeMap<u32, u16>,
}

fn listing() -> Vec<Want> {
    listing_at(&dir().join("profile.txt"))
}

fn listing_at(path: &Path) -> Vec<Want> {
    let mut out: Vec<Want> = Vec::new();
    for l in fs::read_to_string(path).unwrap().lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        match f[0] {
            "dex" => {
                let num = |s: &str| s.split_once('=').unwrap().1.parse::<u64>().unwrap();
                out.push(Want {
                    keys: (f[1].to_owned(), f[2].to_owned()),
                    checksum: num(f[3]) as u32,
                    methods: num(f[4]) as u32,
                    types: num(f[5]) as u32,
                    classes: Vec::new(),
                    flags: BTreeMap::new(),
                });
            }
            "class" => out.last_mut().unwrap().classes.push(f[1].parse().unwrap()),
            "method" => {
                let flags = f[2].trim_start_matches("flags=").parse().unwrap();
                out.last_mut()
                    .unwrap()
                    .flags
                    .insert(f[1].parse().unwrap(), flags);
            }
            _ => panic!("{l}"),
        }
    }
    out
}

fn check(data: &[u8], want: &[Want]) -> ProfileVersion {
    let mut scratch = Vec::new();
    let p = Profile::parse(data, &mut scratch, &Limits::NONE).unwrap();
    let dexes: Vec<_> = p.dex_files().map(|d| d.unwrap()).collect();
    assert_eq!(dexes.len(), want.len());
    for (d, w) in dexes.iter().zip(want) {
        let key = if p.version() == ProfileVersion::P {
            &w.keys.0
        } else {
            &w.keys.1
        };
        assert_eq!(d.key, key.as_bytes());
        assert_eq!((d.checksum, d.method_count), (w.checksum, w.methods));
        if p.version() != ProfileVersion::P {
            assert_eq!(d.type_count, w.types);
        }
        assert_eq!(d.classes().unwrap().collect::<Vec<_>>(), w.classes);
        for m in 0..w.methods {
            assert_eq!(
                d.method_flags(m).unwrap(),
                *w.flags.get(&m).unwrap_or(&0),
                "method {m}"
            );
        }
        let hot: Vec<u32> = d.hot_methods().unwrap().map(|m| m.unwrap()).collect();
        let want_hot: Vec<u32> = w
            .flags
            .iter()
            .filter(|(_, f)| *f & 1 != 0)
            .map(|(m, _)| *m)
            .collect();
        assert_eq!(hot, want_hot);
    }
    p.version()
}

#[test]
fn profiles_equal_the_transcoder_data() {
    let want = listing();
    assert_eq!(
        check(&fs::read(dir().join("baseline.prof")).unwrap(), &want),
        ProfileVersion::P
    );
    assert_eq!(
        check(&fs::read(dir().join("primary.prof")).unwrap(), &want),
        ProfileVersion::S
    );
    let dm = fs::read(dir().join("app.dm")).unwrap();
    let zip = Zip::parse(&dm, &Limits::NONE).unwrap();
    let e = zip.by_name(DM_ENTRY.as_bytes()).unwrap();
    let mut scratch = Vec::new();
    let inner = zip
        .read(&e, &mut scratch, &Limits::NONE)
        .unwrap()
        .data
        .to_vec();
    assert_eq!(check(&inner, &want), ProfileVersion::S);
}

#[test]
fn metadata_equals_the_transcoder_data() {
    let want = listing();
    let data = fs::read(dir().join("baseline.profm")).unwrap();
    let mut scratch = Vec::new();
    let m = ProfileMetadata::parse(&data, &mut scratch, &Limits::NONE).unwrap();
    let entries: Vec<_> = m.dex_files().map(|e| e.unwrap()).collect();
    assert_eq!(entries.len(), want.len());
    for (i, (e, w)) in entries.iter().zip(&want).enumerate() {
        assert_eq!(
            (usize::from(e.index), e.key, e.type_count),
            (i, w.keys.0.as_bytes(), w.types)
        );
        assert_eq!(e.classes().collect::<Vec<_>>(), w.classes);
    }
    // Not a profile, and not metadata.
    let mut scratch = Vec::new();
    assert!(Profile::parse(&data, &mut scratch, &Limits::NONE).is_err());
    let mut scratch = Vec::new();
    let prof = fs::read(dir().join("baseline.prof")).unwrap();
    assert!(ProfileMetadata::parse(&prof, &mut scratch, &Limits::NONE).is_err());
}

#[test]
fn flagged_methods_equal_the_flags_of_each_method() {
    for name in ["baseline.prof", "primary.prof"] {
        let data = fs::read(dir().join(name)).unwrap();
        let mut scratch = Vec::new();
        let p = Profile::parse(&data, &mut scratch, &Limits::NONE).unwrap();
        for d in p.dex_files() {
            let d = d.unwrap();
            let each: Vec<(u32, u16)> = (0..d.method_count)
                .map(|m| (m, d.method_flags(m).unwrap()))
                .filter(|(_, f)| *f != 0)
                .collect();
            let pass: Vec<(u32, u16)> = d.flagged_methods().unwrap().map(Result::unwrap).collect();
            assert!(!pass.is_empty(), "{name}");
            assert_eq!(pass, each, "{name}");
        }
    }
}

/// The app ships a baseline profile of its own DEX files: the one
/// `assets/dexopt/` holds is the transcoder's data, each DEX file's
/// checksum that of the entry its key names, and the metadata beside it
/// reads.
#[test]
fn a_packed_baseline_profile_keys_the_apks_dex_files() {
    let app = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/samples/app");
    let data = fs::read(app.join("app.apk")).unwrap();
    let apk = Apk::parse(&data, &Limits::NONE).unwrap();
    let read = |entry| {
        let mut scratch = Vec::new();
        apk.read(&entry, &mut scratch, &Limits::NONE)
            .unwrap()
            .data
            .to_vec()
    };
    let want = listing_at(&app.join("app.apk.profile.txt"));
    let profile = read(apk.baseline_profile_entry().unwrap());
    assert_eq!(check(&profile, &want), ProfileVersion::P);
    for w in &want {
        let dex = read(apk.zip().by_name(w.keys.0.as_bytes()).unwrap());
        let checksum = u32::from_le_bytes(dex[8..12].try_into().unwrap());
        assert_eq!(checksum, w.checksum, "{}", w.keys.0);
    }
    let metadata = read(apk.baseline_metadata_entry().unwrap());
    let mut scratch = Vec::new();
    let m = ProfileMetadata::parse(&metadata, &mut scratch, &Limits::NONE).unwrap();
    assert_eq!(m.dex_files().count(), want.len());
}
