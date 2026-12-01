//! Every note kind is produced by a test: each kind of `NoteKind::ALL` is
//! named in the test code (files under `tests/`, `tests.rs` modules and
//! `#[cfg(test)]` sections under `src/`), where a test asserts a document
//! that yields it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items,
    reason = "tests"
)]

use std::path::Path;

use apkscope::NoteKind;

/// Appends the test code of `dir` to `out`.
fn collect(dir: &Path, in_tests: bool, out: &mut String) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n != "samples" && n != "data") {
                collect(&p, in_tests, out);
            }
            continue;
        }
        if p.extension().is_none_or(|x| x != "rs")
            || p.file_name().is_some_and(|n| n == "note_catalogue.rs")
        {
            continue;
        }
        let text = std::fs::read_to_string(&p).unwrap();
        if in_tests || p.file_name().is_some_and(|n| n == "tests.rs") {
            out.push_str(&text);
        } else if let Some(at) = text.find("#[cfg(test)]") {
            out.push_str(&text[at..]);
        }
    }
}

#[test]
fn every_note_kind_is_produced_by_a_test() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut code = String::new();
    collect(&root.join("tests"), true, &mut code);
    collect(&root.join("src"), false, &mut code);
    let missing: Vec<String> = NoteKind::ALL
        .iter()
        .map(|k| format!("{k:?}"))
        .filter(|name| {
            let path = format!("NoteKind::{name}");
            !code.match_indices(&path).any(|(at, _)| {
                !code[at + path.len()..]
                    .starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            })
        })
        .collect();
    assert!(missing.is_empty(), "no test produces {missing:?}");
}
