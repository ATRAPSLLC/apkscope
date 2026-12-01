//! The assembly stores of `tests/samples/store/`, built by the .NET 8, 9, 10
//! and 11 SDKs for one ABI each: every assembly the store holds is read
//! (decompressed where it is compressed) and its sha256 equals that of the
//! file the build packed, as recorded in `<build>.inputs.txt`. The stores
//! are the files `<build>.members.txt` lists in the APK.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::missing_docs_in_private_items,
    clippy::cast_possible_truncation,
    reason = "tests"
)]

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use apkscope::{
    limits::Limits,
    store::{AssemblyStore, Compression, IndexWidth, StoreAbi, StoreManifest},
};
use sha2::{Digest, Sha256};

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/samples/store")
}

/// The recorded inputs of a build: name to sha256.
fn inputs(build: &str) -> BTreeMap<String, String> {
    fs::read_to_string(dir().join(format!("{build}.inputs.txt")))
        .unwrap()
        .lines()
        .map(|l| {
            let (name, sha) = l.split_once(' ').unwrap();
            (name.to_owned(), sha.to_owned())
        })
        .collect()
}

/// The store files of a build, as their paths in the APK.
fn store_files(build: &str) -> Vec<String> {
    let members = fs::read_to_string(dir().join(format!("{build}.members.txt"))).unwrap();
    let files: Vec<String> = members
        .lines()
        .filter(|m| {
            (m.starts_with("assemblies/assemblies")
                && (m.ends_with(".blob") || m.ends_with(".manifest")))
                || (m.starts_with("lib/")
                    && (m.ends_with("/libassembly-store.so")
                        || (m.contains("/libassemblies.") && m.ends_with(".blob.so"))))
        })
        .map(str::to_owned)
        .collect();
    assert!(!files.is_empty(), "{build}: no store in the APK");
    for f in &files {
        assert!(
            dir().join(build).join(f).is_file(),
            "{build}: {f} not extracted"
        );
    }
    files
}

/// Per assembly name: its sha256 and compression.
type Read = BTreeMap<String, (String, Option<Compression>)>;

/// Per store: format, ABI and the 64-bit flag.
type Stores = Vec<(u32, Option<StoreAbi>, bool)>;

fn sha256(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Reads every assembly of the stores of `build`: name to (sha256,
/// compression).
fn read(build: &str) -> (Read, Stores) {
    let files = store_files(build);
    let manifest = files
        .iter()
        .find(|f| f.ends_with(".manifest"))
        .map(|f| fs::read(dir().join(build).join(f)).unwrap());
    let names: BTreeMap<(u32, u32), String> = manifest
        .as_deref()
        .map(|m| {
            StoreManifest::new(m)
                .map(|e| {
                    let e = e.unwrap();
                    (
                        (e.store_id, e.index),
                        String::from_utf8(e.name.to_vec()).unwrap(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let mut out = BTreeMap::new();
    let mut stores = Vec::new();
    for f in files.iter().filter(|f| !f.ends_with(".manifest")) {
        let data = fs::read(dir().join(build).join(f)).unwrap();
        let s = AssemblyStore::parse(&data).unwrap();
        stores.push((s.format(), s.abi(), s.is_64bit()));
        if s.format() != 1 {
            // Every descriptor is reached by two index entries.
            let mut reached = vec![0_u32; s.descriptors().len()];
            for e in s.index().iter() {
                reached[e.descriptor_index as usize] += 1;
            }
            assert!(reached.iter().all(|&n| n == 2), "{build}: {reached:?}");
        }
        let mut scratch = Vec::new();
        for a in s.assemblies() {
            let a = a.unwrap();
            let name = match a.name {
                Some(n) => String::from_utf8(n.to_vec()).unwrap(),
                None => {
                    let base = &names[&(s.store_id().unwrap(), a.index)];
                    format!("{base}.dll")
                }
            };
            let compression = s.compression(&a).unwrap().map(|c| c.kind);
            let bytes = s.read(&a, &mut scratch, &Limits::NONE).unwrap();
            assert_eq!(&bytes[..2], b"MZ", "{build}: {name} is not a PE image");
            assert!(
                out.insert(name.clone(), (sha256(&bytes), compression))
                    .is_none(),
                "{build}: {name} twice"
            );
        }
    }
    (out, stores)
}

fn check(build: &str) -> (Read, Stores) {
    let want = inputs(build);
    let (got, stores) = read(build);
    let got_sha: BTreeMap<_, _> = got
        .iter()
        .map(|(k, (s, _))| (k.clone(), s.clone()))
        .collect();
    assert_eq!(got_sha, want, "{build}");
    (got, stores)
}

/// The format, ABI, 64-bit flag and index entry width of a build's one
/// store, read from its ELF library.
fn layout(build: &str, file: &str) -> (u32, Option<StoreAbi>, bool, Option<IndexWidth>) {
    let data = fs::read(dir().join(build).join(file)).unwrap();
    let s = AssemblyStore::parse(&data).unwrap();
    (s.format(), s.abi(), s.is_64bit(), s.index().width())
}

#[test]
fn net8_assembly_store_set() {
    // The index store (id 0) and the arm64 store (id 1), named by the
    // manifest; images compressed with LZ4.
    let (got, stores) = check("net8");
    assert_eq!(stores, [(1, None, false), (1, None, false)]);
    assert!(got.values().any(|(_, c)| *c == Some(Compression::Lz4)));
    let index = fs::read(dir().join("net8/assemblies/assemblies.blob")).unwrap();
    let s = AssemblyStore::parse(&index).unwrap();
    assert_eq!(s.store_id(), Some(0));
    let (g32, g64) = s.global_index();
    assert_eq!((g32.len(), g64.len()), (10, 10));
}

#[test]
fn net9_store_in_a_32_bit_library() {
    let (got, _) = check("net9");
    assert_eq!(
        layout("net9", "lib/x86/libassemblies.x86.blob.so"),
        (2, Some(StoreAbi::X86), false, Some(IndexWidth::Hash32))
    );
    assert!(got.values().all(|(_, c)| *c == Some(Compression::Lz4)));
}

#[test]
fn net10_store_with_ignore_bytes() {
    let (got, _) = check("net10");
    assert_eq!(
        layout("net10", "lib/x86_64/libassembly-store.so"),
        (
            3,
            Some(StoreAbi::X86_64),
            true,
            Some(IndexWidth::Hash64Ignore)
        )
    );
    assert!(got.values().all(|(_, c)| *c == Some(Compression::Lz4)));
}

#[test]
fn net11_coreclr_store() {
    let (got, _) = check("net11");
    let file = "lib/arm64-v8a/libassembly-store.so";
    assert_eq!(
        layout("net11", file),
        (
            3,
            Some(StoreAbi::Arm64),
            true,
            Some(IndexWidth::Hash32Ignore)
        )
    );
    assert!(got.values().all(|(_, c)| *c == Some(Compression::Zstd)));
    // CoreCLR looks assemblies up by the CRC-32 of the name with and
    // without its extension: every index entry is one of the two.
    let data = fs::read(dir().join("net11").join(file)).unwrap();
    let s = AssemblyStore::parse(&data).unwrap();
    let names: Vec<Vec<u8>> = s
        .assemblies()
        .map(|a| a.unwrap().name.unwrap().to_vec())
        .collect();
    let crc = |b: &[u8]| {
        let mut h = flate2::Crc::new();
        h.update(b);
        u64::from(h.sum())
    };
    for e in s.index().iter() {
        let name = &names[e.descriptor_index as usize];
        let stem = &name[..name.iter().rposition(|&b| b == b'.').unwrap()];
        assert!(
            e.name_hash == crc(name) || e.name_hash == crc(stem),
            "{}",
            String::from_utf8_lossy(name)
        );
    }
}
