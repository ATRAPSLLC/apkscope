//! The corpus report: every file under `APKSCOPE_CORPUS` whose magic is an
//! archive, a DEX file or a binary XML document is walked completely, and
//! the outcomes are printed per reason: errors by variant and field, notes
//! by kind, the manifest's outcome on each Android release and the signing
//! schemes. Ignored by default; the numbers go to the maintainers' records,
//! not into assertions.
//!
//! ```sh
//! APKSCOPE_CORPUS=/path/to/dir cargo test --release --test corpus -- --ignored --nocapture
//! ```

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items,
    reason = "tests"
)]

mod support;

use std::{
    collections::BTreeMap,
    io::Read,
    path::{Path, PathBuf},
    time::Instant,
};

use support::walk::{Walk, archive, dex, xml};

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            files(&p, out);
        } else {
            out.push(p);
        }
    }
}

/// Prints a tally, largest first.
fn print(title: &str, tally: &BTreeMap<String, usize>) {
    println!("{title}:");
    let mut rows: Vec<_> = tally.iter().collect();
    rows.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    for (k, n) in rows {
        println!("  {n:>8}  {k}");
    }
}

#[test]
#[ignore = "reads the corpus named by APKSCOPE_CORPUS"]
fn corpus_report() {
    let Some(root) = std::env::var_os("APKSCOPE_CORPUS") else {
        panic!("APKSCOPE_CORPUS is not set");
    };
    let mut all = Vec::new();
    files(Path::new(&root), &mut all);
    all.sort();
    let start = Instant::now();
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    let mut bytes_read = 0_u64;
    let mut w = Walk::default();
    for p in &all {
        let mut head = [0_u8; 4];
        let Ok(mut f) = std::fs::File::open(p) else {
            *kinds.entry("unreadable".to_owned()).or_default() += 1;
            continue;
        };
        if f.read_exact(&mut head).is_err() {
            *kinds.entry("shorter than 4 bytes".to_owned()).or_default() += 1;
            continue;
        }
        let kind = match &head {
            b"PK\x03\x04" | b"PK\x05\x06" => "archive",
            b"dex\n" => "dex",
            [3, 0, 8, 0] => "binary xml",
            _ => {
                *kinds.entry("other".to_owned()).or_default() += 1;
                continue;
            }
        };
        *kinds.entry(kind.to_owned()).or_default() += 1;
        let data = std::fs::read(p).unwrap();
        bytes_read += data.len() as u64;
        let at = p.display().to_string();
        match kind {
            "archive" => archive(&data, &at, &mut w),
            "dex" => {
                dex(&data, &at, &mut w);
            }
            _ => xml(&data, &at, &mut w),
        }
    }
    let elapsed = start.elapsed();
    println!(
        "corpus: {} files, {} bytes walked in {:.1} s",
        all.len(),
        bytes_read,
        elapsed.as_secs_f64()
    );
    print("files by magic", &kinds);
    println!(
        "walked: {} archives, {} DEX files ({} classes, {} instructions), {} XML documents, {} tables ({} entries resolved), {} protobuf documents",
        w.archives,
        w.dex_files,
        w.classes,
        w.instructions,
        w.xml_documents,
        w.tables,
        w.resolved,
        w.protobuf
    );
    print("errors by reason", &w.reasons);
    print("notes by kind", &w.notes);
    print("manifest per release", &w.refusals);
    print("signing", &w.signing);
    for e in w.errors.iter().take(50) {
        println!("  error {e}");
    }
}
