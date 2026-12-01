//! Parse and walk times, with divan's allocation profiler beside them.
//!
//! The committed fixtures are measured by default: a full walk of the
//! largest DEX file (every class, member, code item and instruction), a
//! manifest read, resolving every entry of a resource table, and a ZIP
//! index. `APKSCOPE_BENCH_APK` names an APK to measure the same walks on
//! instead (its first DEX file, manifest and table).
//!
//! ```sh
//! cargo bench --bench parse
//! APKSCOPE_BENCH_APK=/path/to/app.apk cargo bench --bench parse
//! ```
//!
//! The allocation counts the crate guarantees (zero for these walks) are
//! asserted by `tests/allocation.rs`; this bench reports them.

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items,
    reason = "a benchmark harness"
)]

use std::{path::Path, sync::OnceLock};

use apkscope::{
    Apk, Arsc, Axml, Dex, Limits, Manifest, Zip,
    arsc::{Config, PackageChunk},
    res::ResId,
};
use divan::{AllocProfiler, Bencher, black_box};

#[global_allocator]
static ALLOC: AllocProfiler = AllocProfiler::system();

fn main() {
    divan::main();
}

/// The inputs: an APK, its first DEX file, manifest and resource table.
struct Inputs {
    apk: Vec<u8>,
    dex: Vec<u8>,
    manifest: Vec<u8>,
    table: Vec<u8>,
}

/// Reads entry `name` of `apk`.
fn entry(apk: &[u8], name: &[u8]) -> Option<Vec<u8>> {
    let apk = Apk::parse(apk, &Limits::NONE).ok()?;
    let zip = apk.zip();
    let e = zip.by_name(name)?;
    let mut scratch = Vec::new();
    Some(
        zip.read(&e, &mut scratch, &Limits::NONE)
            .ok()?
            .data
            .to_vec(),
    )
}

fn inputs() -> &'static Inputs {
    static INPUTS: OnceLock<Inputs> = OnceLock::new();
    INPUTS.get_or_init(|| {
        let samples = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/samples");
        if let Some(path) = std::env::var_os("APKSCOPE_BENCH_APK") {
            let apk = std::fs::read(path).unwrap();
            return Inputs {
                dex: entry(&apk, b"classes.dex").unwrap(),
                manifest: entry(&apk, b"AndroidManifest.xml").unwrap(),
                table: entry(&apk, b"resources.arsc").unwrap(),
                apk,
            };
        }
        let apk = std::fs::read(samples.join("arsc/arsc.apk")).unwrap();
        Inputs {
            dex: std::fs::read(samples.join("dex/d8-debug-api21.dex")).unwrap(),
            manifest: entry(&apk, b"AndroidManifest.xml").unwrap(),
            table: entry(&apk, b"resources.arsc").unwrap(),
            apk,
        }
    })
}

/// Walks every class, member, code item, try and instruction; returns the
/// number of instructions.
fn walk_dex(bytes: &[u8]) -> u64 {
    let dex = Dex::parse(bytes).unwrap();
    let mut n = 0_u64;
    for class in dex.classes() {
        let Ok(Some(data)) = class.data() else {
            continue;
        };
        for f in data.fields().flatten() {
            black_box(dex.field(f.index).and_then(|r| r.key()).ok());
        }
        for m in data.methods().flatten() {
            black_box(dex.method(m.index).and_then(|r| r.key()).ok());
            if m.code_off == 0 {
                continue;
            }
            let Ok(code) = dex.code_at(m.code_off) else {
                continue;
            };
            for t in code.tries() {
                black_box(code.handler_at(t.handler_off()).ok());
            }
            for insn in code.instructions().flatten() {
                black_box(insn);
                n += 1;
            }
        }
    }
    n
}

#[divan::bench]
fn dex_full_walk(b: Bencher<'_, '_>) {
    let dex = &inputs().dex;
    b.counter(divan::counter::BytesCount::new(dex.len()))
        .bench(|| walk_dex(black_box(dex)));
}

#[divan::bench]
fn manifest_read(b: Bencher<'_, '_>) {
    let xml = &inputs().manifest;
    b.bench(|| {
        let doc = Axml::parse(black_box(xml), &Limits::NONE).unwrap();
        let m = Manifest::new(&doc).unwrap();
        black_box(m.package());
        black_box(m.uses_permissions().count())
    });
}

#[divan::bench]
fn table_resolve_all(b: Bencher<'_, '_>) {
    let table = &inputs().table;
    let arsc = Arsc::parse(table, &Limits::NONE).unwrap();
    let config = Config::default();
    b.bench(|| {
        let mut n = 0_u32;
        for package in arsc.packages() {
            let pkg = package.id();
            for chunk in package.chunks() {
                if let PackageChunk::Type(ty) = chunk {
                    for (index, _) in ty.entries() {
                        let id = (pkg << 24) | (u32::from(ty.id()) << 16) | u32::from(index);
                        black_box(arsc.resolve(ResId(id), &config).ok());
                        n += 1;
                    }
                }
            }
        }
        n
    });
}

#[divan::bench]
fn zip_index(b: Bencher<'_, '_>) {
    let apk = &inputs().apk;
    b.counter(divan::counter::BytesCount::new(apk.len()))
        .bench(|| {
            Zip::parse(black_box(apk), &Limits::NONE)
                .unwrap()
                .entries()
                .count()
        });
}
