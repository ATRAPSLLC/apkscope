//! JNI names against the symbols a library built from `javac -h` headers
//! exports (`tests/samples/jni/`): every native method's short name, or
//! its long name where the short one is shared by overloads, is one of the
//! symbols `nm -D` lists, and every symbol is matched.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items
)]

use std::{collections::BTreeSet, path::PathBuf};

use apkscope::{Dex, jni::JniNames};

#[test]
fn native_methods_equal_the_library_symbols() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/samples/jni");
    let data = std::fs::read(dir.join("classes.dex")).unwrap();
    let dex = Dex::parse(&data).unwrap();
    let symbols: BTreeSet<String> = std::fs::read_to_string(dir.join("libnative.so.nm.txt"))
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
