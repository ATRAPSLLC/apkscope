//! Allocation counts of the walks the crate makes without allocating: a
//! global allocator counts the allocations of the calling thread while a
//! walk runs over the committed fixtures, and every count is zero.
//!
//! Counted: a full DEX walk (every class, member, code item, try, handler,
//! instruction and debug event), the events and attributes of every binary
//! XML document, resolving every entry of every resource table, the entries
//! of a ZIP index and the reads of its stored entries, and the manifest's
//! package and permissions. Parsing a ZIP or binary XML document is not
//! counted: it builds the entry index and the note list, which are the
//! crate's allocation sites.

#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items,
    reason = "a test with a counting global allocator"
)]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    path::{Path, PathBuf},
};

use apkscope::{
    Apk, Arsc, Axml, Dex, Limits, Manifest, Zip,
    arsc::{Config, PackageChunk},
    axml::Event,
    res::ResId,
};

/// Counts allocations of the threads that turned counting on.
struct Counting;

thread_local! {
    /// The allocations counted on this thread, if counting.
    static COUNT: Cell<Option<u64>> = const { Cell::new(None) };
}

/// Counts one allocation if this thread counts.
fn bump() {
    let _ = COUNT.try_with(|c| {
        if let Some(n) = c.get() {
            c.set(Some(n + 1));
        }
    });
}

// SAFETY: every method forwards to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        bump();
        // SAFETY: the caller's contract is passed on.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        bump();
        // SAFETY: the caller's contract is passed on.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        bump();
        // SAFETY: the caller's contract is passed on.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller's contract is passed on.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Runs `f`, returning its result and the allocations it made.
fn count<R>(f: impl FnOnce() -> R) -> (R, u64) {
    COUNT.with(|c| c.set(Some(0)));
    let r = f();
    let n = COUNT.with(|c| c.replace(None)).unwrap();
    (r, n)
}

fn samples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/samples")
}

/// Files under `tests/samples/<dir>` ending in `ext`.
fn files(dir: &str, ext: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(samples().join(dir))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.to_str().unwrap().ends_with(ext))
        .collect();
    v.sort();
    assert!(!v.is_empty(), "{dir}/*{ext}");
    v
}

/// Walks every item of a DEX file; returns the number of items read.
fn walk_dex(bytes: &[u8]) -> u64 {
    let dex = Dex::parse(bytes).unwrap();
    let mut n = 0_u64;
    for class in dex.classes() {
        n += 1;
        class.descriptor().unwrap();
        class.interfaces().unwrap();
        let Some(data) = class.data().unwrap() else {
            continue;
        };
        for f in data.fields() {
            let f = f.unwrap();
            dex.field(f.index).unwrap().key().unwrap();
            n += 1;
        }
        for m in data.methods() {
            let m = m.unwrap();
            dex.method(m.index).unwrap().key().unwrap();
            n += 1;
            if m.code_off == 0 {
                continue;
            }
            let code = dex.code_at(m.code_off).unwrap();
            for t in code.tries() {
                let h = code.handler_at(t.handler_off()).unwrap();
                for p in h.pairs() {
                    p.unwrap();
                    n += 1;
                }
                h.catch_all().unwrap();
            }
            for insn in code.instructions() {
                insn.unwrap();
                n += 1;
            }
            if code.debug_info_off() != 0 {
                for e in dex.debug_info_at(code.debug_info_off()).unwrap().events() {
                    e.unwrap();
                    n += 1;
                }
            }
        }
    }
    n
}

#[test]
fn dex_walks_do_not_allocate() {
    let mut paths = files("dex", ".dex");
    paths.push(samples().join("hello/classes.dex"));
    for p in paths {
        let bytes = std::fs::read(&p).unwrap();
        let (items, allocs) = count(|| walk_dex(&bytes));
        assert!(items > 0);
        assert_eq!(allocs, 0, "{}", p.display());
    }
}

/// Every APK fixture with a manifest and a resource table.
fn apks() -> Vec<PathBuf> {
    let mut v = files("arsc", ".apk");
    v.push(samples().join("hello/hello.apk"));
    v
}

#[test]
fn zip_entries_and_stored_reads_do_not_allocate() {
    for p in apks() {
        let bytes = std::fs::read(&p).unwrap();
        let zip = Zip::parse(&bytes, &Limits::NONE).unwrap();
        let ((), allocs) = count(|| {
            for e in zip.entries() {
                e.name();
                if let Ok(data) = e.stored_bytes() {
                    std::hint::black_box(data);
                }
                if let Some(again) = zip.by_name(e.name()) {
                    std::hint::black_box(again.data_range().ok());
                }
            }
        });
        assert_eq!(allocs, 0, "{}", p.display());
    }
}

/// Reads entry `name` of `apk` into an owned buffer.
fn entry(bytes: &[u8], name: &[u8]) -> Vec<u8> {
    let apk = Apk::parse(bytes, &Limits::NONE).unwrap();
    let zip = apk.zip();
    let e = zip.by_name(name).unwrap();
    let mut scratch = Vec::new();
    zip.read(&e, &mut scratch, &Limits::NONE)
        .unwrap()
        .data
        .to_vec()
}

#[test]
fn xml_events_and_manifest_reads_do_not_allocate() {
    for p in apks() {
        let bytes = std::fs::read(&p).unwrap();
        let xml = entry(&bytes, b"AndroidManifest.xml");
        let doc = Axml::parse(&xml, &Limits::NONE).unwrap();
        let (n, allocs) = count(|| {
            let mut n = 0_u64;
            for e in doc.events() {
                if let Event::StartElement(el) = e.unwrap() {
                    for a in el.attributes() {
                        std::hint::black_box(a.unwrap());
                        n += 1;
                    }
                }
                n += 1;
            }
            n
        });
        assert!(n > 0);
        assert_eq!(allocs, 0, "{} events", p.display());
        let manifest = Manifest::new(&doc).unwrap();
        let ((), allocs) = count(|| {
            std::hint::black_box(manifest.package());
            for u in manifest.uses_permissions() {
                std::hint::black_box(u.ok());
            }
        });
        assert_eq!(allocs, 0, "{} manifest", p.display());
    }
}

#[test]
fn resolving_every_resource_does_not_allocate() {
    for p in files("arsc", ".apk") {
        let bytes = std::fs::read(&p).unwrap();
        let table = entry(&bytes, b"resources.arsc");
        let arsc = Arsc::parse(&table, &Limits::NONE).unwrap();
        let config = Config::default();
        let (n, allocs) = count(|| {
            let mut n = 0_u64;
            for package in arsc.packages() {
                let pkg = package.id();
                for chunk in package.chunks() {
                    let PackageChunk::Type(ty) = chunk else {
                        continue;
                    };
                    for (index, _) in ty.entries() {
                        let id = (pkg << 24) | (u32::from(ty.id()) << 16) | u32::from(index);
                        std::hint::black_box(arsc.resolve(ResId(id), &config).ok());
                        n += 1;
                    }
                }
            }
            n
        });
        assert!(n > 0, "{}", p.display());
        assert_eq!(allocs, 0, "{}", p.display());
    }
}

#[test]
fn the_counter_counts() {
    // The instrument itself: a vector, and a ZIP index (an allocation site).
    let ((), n) = count(|| {
        std::hint::black_box(vec![1_u8; 3]);
    });
    assert_eq!(n, 1);
    let bytes = std::fs::read(samples().join("hello/hello.apk")).unwrap();
    let (zip, n) = count(|| Zip::parse(&bytes, &Limits::NONE).unwrap());
    assert!(n > 0);
    // Another thread's allocations are not counted: spawning costs the same
    // whether the child allocates or not.
    let spawn = |child_allocs: usize| {
        count(|| {
            std::thread::scope(|s| {
                s.spawn(move || {
                    for _ in 0..child_allocs {
                        std::hint::black_box(vec![0_u8; 8]);
                    }
                });
            });
        })
        .1
    };
    assert_eq!(spawn(100), spawn(0));
    drop(zip);
}
