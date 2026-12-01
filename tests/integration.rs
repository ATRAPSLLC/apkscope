//! Whole-file walks of every clean fixture under `tests/samples/`: every
//! archive (and every archive inside it), every DEX file in it or beside it
//! (every class, member, code item, try, handler, instruction, debug event,
//! annotation and static value), every binary XML document (every event and
//! attribute), every resource table (every entry resolved) and every
//! protobuf document of a bundle. No item fails on clean input, and each
//! DEX file's class count equals the `Class #` count of its `dexdump`
//! listing where one is committed.
//!
//! The deliberately tampered fixtures (`axml/tamper.apk`) are walked by
//! their own tests.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items,
    reason = "tests"
)]

use std::{
    fmt::Write,
    path::{Path, PathBuf},
};

mod support;

use support::walk::{Walk, archive, dex};

fn samples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/samples")
}

/// The `Class #` count of a `dexdump` listing.
fn listed_classes(path: &Path) -> Option<usize> {
    let text = std::fs::read_to_string(format!("{}.dexdump.txt", path.display())).ok()?;
    // `-h` prints a `Class #N header:` block before each `Class #N -` one.
    Some(
        text.lines()
            .filter(|l| l.starts_with("Class #") && l.trim_end().ends_with('-'))
            .count(),
    )
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n != "build" && n != "corpus") {
                files(&p, out);
            }
        } else {
            out.push(p);
        }
    }
}

#[test]
fn every_clean_fixture_walks_without_item_errors() {
    let root = samples();
    let mut all = Vec::new();
    files(&root, &mut all);
    all.sort();
    let mut w = Walk::default();
    let mut report = String::new();
    for p in &all {
        let rel = p.strip_prefix(&root).unwrap().display().to_string();
        if rel == "axml/tamper.apk" {
            continue;
        }
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        let bytes = std::fs::read(p).unwrap();
        match ext {
            "apk" | "aab" | "apks" | "xapk" | "apkm" | "zip" => archive(&bytes, &rel, &mut w),
            "dex" if !rel.starts_with("container/container") => {
                let n = dex(&bytes, &rel, &mut w);
                if let Some(listed) = listed_classes(p) {
                    assert_eq!(n, listed, "{rel}: classes");
                    writeln!(report, "{rel}: {n} classes as listed").unwrap();
                }
            }
            _ => {}
        }
    }
    println!("{report}{w:#?}");
    assert!(w.errors.is_empty(), "{:#?}", w.errors);
    // Every kind of walk reached something.
    assert!(w.dex_files > 20 && w.classes > 0 && w.instructions > 0);
    assert!(w.xml_documents > 0 && w.xml_events > 0);
    assert!(w.tables > 0 && w.resolved > 0);
    assert!(w.protobuf > 0 && w.archives > 20);
}
