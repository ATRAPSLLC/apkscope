//! JNI names against the symbols a library built from `javac -h` headers
//! exports (`tests/samples/jni/`): every native method's short name, or
//! its long name where the short one is shared by overloads, is one of the
//! symbols `nm -D` lists, and every symbol is matched. In the packaged app
//! (`jni.apk`) the methods a library registers in `JNI_OnLoad` instead are
//! exported by no name and listed by the build's registration table.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items
)]

use std::{collections::BTreeSet, fs, path::PathBuf};

use apkscope::{Apk, Dex, Limits, dex::mutf8::DexStr, jni::JniNames};

#[test]
fn native_methods_equal_the_library_symbols() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/samples/jni");
    let data = fs::read(dir.join("classes.dex")).unwrap();
    let dex = Dex::parse(&data).unwrap();
    let symbols: BTreeSet<String> = fs::read_to_string(dir.join("libnative.so.nm.txt"))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    let mut names = Vec::new();
    for class in dex.classes() {
        let Some(data) = class.data().unwrap() else {
            continue;
        };
        for m in data.methods() {
            let m = m.unwrap();
            if !m.access_flags.is_native() {
                continue;
            }
            let names_of = JniNames::new(&dex, m.index);
            let mut short = String::new();
            let mut long = String::new();
            names_of.write_short(&mut short).unwrap();
            names_of.write_long(&mut long).unwrap();
            assert!(long.starts_with(&short));
            names.push((short, long));
        }
    }
    assert_eq!(names.len(), 5);
    let mut matched = BTreeSet::new();
    for (short, long) in &names {
        let overloaded = names.iter().filter(|(s, _)| s == short).count() > 1;
        let want = if overloaded { long } else { short };
        assert!(symbols.contains(want), "{want} not exported");
        matched.insert(want.clone());
    }
    assert_eq!(matched, symbols);
}

/// A DEX string as text.
fn text(s: &DexStr<'_>) -> String {
    String::from_utf16_lossy(&s.chars().collect::<Vec<u16>>())
}

/// Each native method of `dex`: its class's internal name, its name, its
/// descriptor, and the JNI name a library exports it by (the long one where
/// overloads share the short one).
fn natives(dex: &Dex<'_>) -> Vec<(String, String, String, String)> {
    let mut found = Vec::new();
    for class in dex.classes() {
        let Some(data) = class.data().unwrap() else {
            continue;
        };
        for m in data.methods() {
            let m = m.unwrap();
            if !m.access_flags.is_native() {
                continue;
            }
            let method = dex.method(m.index).unwrap();
            let class = text(&method.class_descriptor().unwrap());
            let internal = class
                .strip_prefix('L')
                .and_then(|c| c.strip_suffix(';'))
                .unwrap()
                .to_owned();
            let proto = method.proto().unwrap();
            let mut descriptor = String::from("(");
            for t in proto.parameters.iter() {
                descriptor.push_str(&text(&dex.type_descriptor(t).unwrap()));
            }
            descriptor.push(')');
            descriptor.push_str(&text(&dex.type_descriptor(proto.return_type()).unwrap()));
            let names = JniNames::new(dex, m.index);
            let mut short = String::new();
            let mut long = String::new();
            names.write_short(&mut short).unwrap();
            names.write_long(&mut long).unwrap();
            found.push((
                internal,
                text(&method.name().unwrap()),
                descriptor,
                short,
                long,
            ));
        }
    }
    found
        .iter()
        .map(|(class, name, descriptor, short, long)| {
            let overloaded = found.iter().filter(|other| &other.3 == short).count() > 1;
            let exported = if overloaded { long } else { short };
            (
                class.clone(),
                name.clone(),
                descriptor.clone(),
                exported.clone(),
            )
        })
        .collect()
}

#[test]
fn a_packaged_librarys_methods_are_exported_or_registered() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/samples/jni");
    let bytes = fs::read(dir.join("jni.apk")).unwrap();
    let apk = Apk::parse(&bytes, &Limits::NONE).unwrap();
    let entry = apk.dex_entries().next().unwrap();
    let mut scratch = Vec::new();
    let data = apk
        .read(&entry, &mut scratch, &Limits::NONE)
        .unwrap()
        .data
        .to_vec();
    let dex = Dex::parse(&data).unwrap();
    let natives = natives(&dex);
    assert_eq!(natives.len(), 8);

    let registered: BTreeSet<(String, String, String, String)> =
        fs::read_to_string(dir.join("jni.apk.registered.txt"))
            .unwrap()
            .lines()
            .map(|line| {
                let fields: Vec<&str> = line.split(' ').collect();
                assert_eq!(fields.len(), 5, "{line}");
                (
                    fields[0].to_owned(),
                    fields[1].to_owned(),
                    fields[2].to_owned(),
                    fields[3].to_owned(),
                )
            })
            .collect();
    let abis: Vec<String> = apk
        .native_libraries()
        .map(|lib| {
            assert_eq!(lib.name, b"libnative.so");
            String::from_utf8(lib.abi.to_vec()).unwrap()
        })
        .collect();
    assert_eq!(abis, ["arm64-v8a", "armeabi-v7a"]);

    for abi in &abis {
        let listing = dir.join(format!("jni.apk@lib@{abi}@libnative.so.nm.txt"));
        let symbols: BTreeSet<String> = fs::read_to_string(listing)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert!(symbols.contains("JNI_OnLoad"));
        let mut exported = BTreeSet::new();
        let mut listed = 0;
        for (class, name, descriptor, symbol) in &natives {
            let key = (abi.clone(), class.clone(), name.clone(), descriptor.clone());
            if registered.contains(&key) {
                assert!(
                    !symbols.contains(symbol),
                    "{symbol} is registered, not exported"
                );
                listed += 1;
            } else {
                assert!(symbols.contains(symbol), "{symbol} not exported");
                exported.insert(symbol.clone());
            }
        }
        assert_eq!(listed, 3, "{abi}");
        let statics: BTreeSet<String> = symbols
            .iter()
            .filter(|s| s.starts_with("Java_"))
            .cloned()
            .collect();
        assert_eq!(exported, statics, "{abi}");
    }
}
