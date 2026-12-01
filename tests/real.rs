//! Real samples, read through an environment variable; ignored by default.
//!
//! `APKSCOPE_REAL` names a file or a directory. Every `.dex` file under it is
//! walked completely (every class, member, code item, try, handler, debug
//! stream, annotation and static value) and audited. The test prints counts
//! per file and fails on any item that cannot be read. Real samples are not
//! committed; their numbers go to the checkpoint, not into assertions.
//!
//! ```sh
//! APKSCOPE_REAL=/path/to/dir cargo test --test real -- --ignored --nocapture
//! ```
//!
//! `APKSCOPE_REAL_XMLTREE` names a directory of archives and `aapt2 dump
//! xmltree` listings named as the fixtures' are
//! (`<archive>@<entry path, / as @>.xmltree.txt`, diagnostics in
//! `.xmltree.err`). Every listing is compared with apkscope's, byte for
//! byte; a document aapt2 cannot open must be one Android 17 refuses. The
//! framework's own documents make such a directory:
//!
//! ```sh
//! docker run --rm -v "$dir:/out" <fixture image> sh -c 'cd /out &&
//!   cp /opt/sdk/platforms/android-36/android.jar . &&
//!   unzip -Z1 android.jar | grep -E "^(res/.*\.xml|AndroidManifest\.xml)$" |
//!   xargs -d "\n" -n 1 sh -c '"'"'f="android.jar@$(printf "%s" "$1" | tr / @).xmltree";
//!     aapt2 dump xmltree --file "$1" android.jar >"$f.txt" 2>"$f.err"'"'"' _'
//! ```

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items
)]

use std::path::{Path, PathBuf};

use apkscope::{
    Axml, Dex, Limits, Notes, Platform, Zip,
    dex::{
        annotation::{AnnotationSet, AnnotationSetRefList},
        value::EncodedValue,
    },
};

/// Counts of one walk.
#[derive(Debug, Default)]
struct Counts {
    classes: usize,
    methods: usize,
    with_code: usize,
    code_units: usize,
    tries: usize,
    debug_events: usize,
    instructions: usize,
    payloads: usize,
    round_trip_failures: usize,
    annotations: usize,
    values: usize,
    errors: Vec<String>,
}

/// Collects `.dex` files under `p`.
fn collect(p: &Path, out: &mut Vec<PathBuf>) {
    if p.is_dir() {
        for e in std::fs::read_dir(p).unwrap() {
            collect(&e.unwrap().path(), out);
        }
    } else if p.extension().is_some_and(|x| x == "dex") {
        out.push(p.to_path_buf());
    }
}

/// Walks a value and its children.
fn walk_value(v: &EncodedValue<'_>, c: &mut Counts) {
    c.values += 1;
    match v {
        EncodedValue::Array(a) => {
            for x in a.iter() {
                match x {
                    Ok(x) => walk_value(&x, c),
                    Err(e) => c.errors.push(format!("value: {e}")),
                }
            }
        }
        EncodedValue::Annotation(a) => {
            for e in a.elements() {
                match e {
                    Ok(e) => walk_value(&e.value, c),
                    Err(e) => c.errors.push(format!("element: {e}")),
                }
            }
        }
        _ => {}
    }
}

/// Walks an annotation set.
fn walk_set(dex: &Dex<'_>, off: u32, limits: &Limits, c: &mut Counts) {
    if off == 0 {
        return;
    }
    match AnnotationSet::parse(dex.data(), off as usize, limits) {
        Ok(set) => {
            for item in set.iter() {
                match item {
                    Ok(item) => {
                        c.annotations += 1;
                        walk_value(&EncodedValue::Annotation(item.annotation()), c);
                    }
                    Err(e) => c.errors.push(format!("annotation item: {e}")),
                }
            }
        }
        Err(e) => c.errors.push(format!("annotation set: {e}")),
    }
}

/// Walks one file completely.
fn walk(bytes: &[u8]) -> (Counts, Notes) {
    let limits = Limits::NONE.with_value_depth(64);
    let (dex, mut notes) = Dex::parse_with(bytes, &limits).unwrap();
    dex.audit(&limits, &mut notes);
    let mut c = Counts::default();
    for class in dex.classes() {
        c.classes += 1;
        if let Err(e) = class.descriptor() {
            c.errors.push(format!("descriptor: {e}"));
        }
        if let Err(e) = class.interfaces() {
            c.errors.push(format!("interfaces: {e}"));
        }
        match class.static_values(&limits) {
            Ok(Some(a)) => walk_value(&EncodedValue::Array(a), &mut c),
            Ok(None) => {}
            Err(e) => c.errors.push(format!("static values: {e}")),
        }
        match class.annotations() {
            Ok(Some(dir)) => {
                walk_set(&dex, dir.class_annotations_off(), &limits, &mut c);
                for f in dir.fields().iter().chain(dir.methods().iter()) {
                    walk_set(&dex, f.annotations_off(), &limits, &mut c);
                }
                for p in dir.parameters() {
                    match AnnotationSetRefList::parse(
                        dex.data(),
                        p.annotations_off() as usize,
                        &limits,
                    ) {
                        Ok(list) => {
                            for e in list.entries() {
                                walk_set(&dex, e.off(), &limits, &mut c);
                            }
                        }
                        Err(e) => c.errors.push(format!("parameter annotations: {e}")),
                    }
                }
            }
            Ok(None) => {}
            Err(e) => c.errors.push(format!("annotations: {e}")),
        }
        let data = match class.data() {
            Ok(Some(d)) => d,
            Ok(None) => continue,
            Err(e) => {
                c.errors.push(format!("class data: {e}"));
                continue;
            }
        };
        for f in data.fields() {
            match f {
                Ok(f) => {
                    if let Err(e) = dex.field(f.index).and_then(|r| r.key().map(|_| ())) {
                        c.errors.push(format!("field: {e}"));
                    }
                }
                Err(e) => c.errors.push(format!("fields: {e}")),
            }
        }
        for m in data.methods() {
            let m = match m {
                Ok(m) => m,
                Err(e) => {
                    c.errors.push(format!("methods: {e}"));
                    continue;
                }
            };
            c.methods += 1;
            if let Err(e) = dex.method(m.index).and_then(|r| r.key().map(|_| ())) {
                c.errors.push(format!("method key: {e}"));
            }
            if m.code_off == 0 {
                continue;
            }
            let code = match dex.code_at(m.code_off) {
                Ok(code) => code,
                Err(e) => {
                    c.errors.push(format!("code: {e}"));
                    continue;
                }
            };
            c.with_code += 1;
            c.code_units += code.insns().len();
            for t in code.tries() {
                c.tries += 1;
                match code.handler_at(t.handler_off()) {
                    Ok(h) => {
                        for p in h.pairs() {
                            if let Err(e) = p {
                                c.errors.push(format!("handler pair: {e}"));
                            }
                        }
                        if let Err(e) = h.catch_all() {
                            c.errors.push(format!("catch all: {e}"));
                        }
                    }
                    Err(e) => c.errors.push(format!("handler: {e}")),
                }
            }
            if let Err(e) = code.end() {
                c.errors.push(format!("code end: {e}"));
            }
            let units = code.insns();
            for insn in code.instructions() {
                match insn {
                    Ok(insn) => {
                        c.instructions += 1;
                        let mut out = [0_u16; 5];
                        match insn.encode(&mut out) {
                            Some(n) => {
                                let same = (0..n)
                                    .all(|k| units.get(insn.offset as usize + k) == Some(out[k]));
                                if !same {
                                    c.round_trip_failures += 1;
                                }
                            }
                            None => c.payloads += 1,
                        }
                    }
                    Err(e) => c.errors.push(format!("instruction: {e}")),
                }
            }
            if code.debug_info_off() != 0 {
                match dex.debug_info_at(code.debug_info_off()) {
                    Ok(info) => {
                        for e in info.events() {
                            match e {
                                Ok(_) => c.debug_events += 1,
                                Err(e) => c.errors.push(format!("debug: {e}")),
                            }
                        }
                    }
                    Err(e) => c.errors.push(format!("debug info: {e}")),
                }
            }
        }
    }
    (c, notes)
}

#[test]
#[ignore = "reads real samples named by APKSCOPE_REAL"]
fn real_dex_files_walk_without_item_errors() {
    let Ok(root) = std::env::var("APKSCOPE_REAL") else {
        panic!("set APKSCOPE_REAL to a file or directory");
    };
    let mut files = Vec::new();
    collect(Path::new(&root), &mut files);
    assert!(!files.is_empty(), "no .dex under {root}");
    let mut failed = 0;
    for f in files {
        let bytes = std::fs::read(&f).unwrap();
        let (c, notes) = walk(&bytes);
        println!(
            "{}: classes {} methods {} with code {} code units {} instructions {} payloads {} round-trip failures {} tries {} debug events {} annotations {} values {} notes {:?} errors {}",
            f.display(),
            c.classes,
            c.methods,
            c.with_code,
            c.code_units,
            c.instructions,
            c.payloads,
            c.round_trip_failures,
            c.tries,
            c.debug_events,
            c.annotations,
            c.values,
            notes.iter().map(|n| n.kind).collect::<Vec<_>>(),
            c.errors.len()
        );
        for e in c.errors.iter().take(10) {
            println!("  {e}");
        }
        // Decode throughput: every instruction of every code item, once.
        let dex = Dex::parse(&bytes).unwrap();
        let start = std::time::Instant::now();
        let mut n = 0_usize;
        for class in dex.classes() {
            let Ok(Some(data)) = class.data() else {
                continue;
            };
            for m in data.methods().flatten() {
                if m.code_off == 0 {
                    continue;
                }
                if let Ok(code) = dex.code_at(m.code_off) {
                    n += code.instructions().flatten().count();
                }
            }
        }
        let secs = start.elapsed().as_secs_f64();
        println!(
            "  decode: {n} instructions in {:.1} ms ({:.0} per second)",
            secs * 1e3,
            n as f64 / secs
        );
        if !c.errors.is_empty() || c.round_trip_failures > 0 {
            failed += 1;
        }
    }
    assert_eq!(failed, 0);
}

#[test]
#[ignore = "reads APKSCOPE_REAL_XMLTREE"]
fn real_xmltree_listings_equal_aapt2() {
    let Ok(dir) = std::env::var("APKSCOPE_REAL_XMLTREE") else {
        eprintln!("APKSCOPE_REAL_XMLTREE is not set");
        return;
    };
    let dir = PathBuf::from(dir);
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".xmltree.txt"))
        .collect();
    names.sort();
    let mut archives = std::collections::BTreeMap::new();
    let (mut same, mut refused, mut differ) = (0, 0, Vec::new());
    for name in &names {
        let stem = name.strip_suffix(".xmltree.txt").unwrap();
        let (archive, entry) = stem.split_once('@').unwrap();
        let bytes = archives
            .entry(archive.to_owned())
            .or_insert_with(|| std::fs::read(dir.join(archive)).unwrap());
        let zip = Zip::parse(bytes, &Limits::NONE).unwrap();
        let e = zip.by_name(entry.replace('@', "/").as_bytes()).unwrap();
        let mut scratch = Vec::new();
        let read = zip.read(&e, &mut scratch, &Limits::NONE).unwrap();
        let listing = std::fs::read_to_string(dir.join(name)).unwrap();
        let errors =
            std::fs::read_to_string(dir.join(format!("{stem}.xmltree.err"))).unwrap_or_default();
        let doc = Axml::parse(&read.data, &Limits::NONE).unwrap();
        if errors.contains("failed to parse file as binary XML") {
            assert!(doc.android_refusal(Platform::LATEST).is_some(), "{name}");
            refused += 1;
            continue;
        }
        let mut text = String::new();
        let _ = doc.write_xmltree(Platform::LATEST, &mut text);
        if text == listing {
            same += 1;
        } else {
            differ.push(name.clone());
        }
    }
    println!(
        "xmltree: {same} equal, {refused} refused by both, {} differ",
        differ.len()
    );
    for d in differ.iter().take(20) {
        println!("differs: {d}");
    }
    assert!(differ.is_empty());
}
