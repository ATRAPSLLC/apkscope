//! Every binary XML fixture against its recorded `aapt2 dump xmltree`
//! listing (build-tools 37, which reads as Android 17), byte for byte, and
//! every tampered document against the facts registered for it.
//!
//! A listing is named `<apk>.xmltree.txt` for the manifest of `<apk>`, or
//! `<apk>@<entry path, / as @>.xmltree.txt` for one of its entries; aapt2's
//! diagnostics for a tampered document are in `.xmltree.err` beside it.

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
    Apk, Axml, Limits, NoteKind, Notes, Platform,
    axml::{NoNames, NodeFault, XmlRefusal},
    res::PoolFault,
};

fn samples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/samples")
}

struct Listed {
    name: String,
    document: Vec<u8>,
    listing: String,
    errors: Option<String>,
}

/// Returns every recorded listing with the document it lists.
fn listed() -> Vec<Listed> {
    let mut out = Vec::new();
    let mut dirs = vec![samples()];
    while let Some(dir) = dirs.pop() {
        for e in std::fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                if p.file_name().is_some_and(|n| n != "build") {
                    dirs.push(p);
                }
                continue;
            }
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            let Some(stem) = name.strip_suffix(".xmltree.txt") else {
                continue;
            };
            let (apk, entry) = stem.split_once(".apk").unwrap();
            let bytes = std::fs::read(dir.join(format!("{apk}.apk"))).unwrap();
            let view = Apk::parse(&bytes, &Limits::NONE).unwrap();
            let entry = match entry.strip_prefix('@') {
                None => view.manifest_entry().unwrap(),
                Some(path) => view
                    .zip()
                    .by_name(path.replace('@', "/").as_bytes())
                    .unwrap(),
            };
            let mut scratch = Vec::new();
            let read = view.read(&entry, &mut scratch, &Limits::NONE).unwrap();
            let errors = std::fs::read_to_string(dir.join(format!("{stem}.xmltree.err"))).ok();
            out.push(Listed {
                name: name.clone(),
                document: read.data.to_vec(),
                listing: std::fs::read_to_string(&p).unwrap(),
                errors,
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn all_notes(doc: &Axml<'_>) -> Vec<NoteKind> {
    let mut notes = Notes::new(&Limits::NONE);
    doc.audit(&mut notes);
    let mut kinds: Vec<NoteKind> = doc
        .notes()
        .iter()
        .chain(notes.iter())
        .map(|n| n.kind)
        .collect();
    kinds.sort();
    kinds.dedup();
    kinds
}

/// What is registered for one tampered document: the refusal at Android 17
/// and at Android 5, the note kinds of parse and audit, and whether the
/// Android 17 walk ends with an error.
struct Case {
    name: &'static str,
    latest: Option<XmlRefusal>,
    oldest: Option<XmlRefusal>,
    notes: &'static [NoteKind],
    walk_ends_early: bool,
}

const CASES: &[Case] = &[
    Case {
        name: "attr-size-16",
        latest: None,
        oldest: None,
        notes: &[NoteKind::AttributeSize],
        walk_ends_early: true,
    },
    Case {
        name: "attr-size-24",
        latest: None,
        oldest: None,
        notes: &[NoteKind::AttributeSize],
        walk_ends_early: false,
    },
    Case {
        name: "attr-start-24",
        latest: None,
        oldest: None,
        notes: &[NoteKind::AttributeStart],
        walk_ends_early: false,
    },
    Case {
        name: "bad-node",
        latest: None,
        oldest: None,
        notes: &[NoteKind::UnbalancedElement],
        walk_ends_early: true,
    },
    Case {
        name: "blank-name",
        latest: None,
        oldest: None,
        notes: &[],
        walk_ends_early: false,
    },
    Case {
        name: "name-past-pool",
        latest: None,
        oldest: None,
        notes: &[NoteKind::StringIndexOutOfRange],
        walk_ends_early: false,
    },
    Case {
        name: "no-pool",
        latest: Some(XmlRefusal::NoStringPool),
        oldest: Some(XmlRefusal::NoStringPool),
        notes: &[NoteKind::StringIndexOutOfRange],
        walk_ends_early: false,
    },
    Case {
        name: "outer-type",
        latest: Some(XmlRefusal::OuterType),
        oldest: None,
        notes: &[NoteKind::OuterChunkType],
        walk_ends_early: false,
    },
    Case {
        name: "oversize",
        latest: Some(XmlRefusal::OuterBounds),
        oldest: Some(XmlRefusal::OuterBounds),
        notes: &[NoteKind::DeclaredFileSize],
        walk_ends_early: false,
    },
    Case {
        name: "pool-unterminated",
        latest: Some(XmlRefusal::Pool(PoolFault::LastUtf16Unterminated)),
        oldest: None,
        notes: &[NoteKind::StringUnterminated],
        walk_ends_early: false,
    },
    Case {
        name: "repeated-pool",
        latest: None,
        oldest: None,
        notes: &[NoteKind::RepeatedChunk],
        walk_ends_early: false,
    },
    Case {
        name: "trailing",
        latest: None,
        oldest: None,
        notes: &[NoteKind::DeclaredFileSize],
        walk_ends_early: false,
    },
    Case {
        name: "unknown-node",
        latest: None,
        oldest: None,
        notes: &[NoteKind::UnknownChunk],
        walk_ends_early: false,
    },
    Case {
        name: "unknown-prelude",
        latest: None,
        oldest: None,
        notes: &[NoteKind::UnknownChunk],
        walk_ends_early: false,
    },
    Case {
        name: "utf8-length",
        latest: None,
        oldest: None,
        notes: &[NoteKind::StringLengthDiffers],
        walk_ends_early: false,
    },
    Case {
        name: "values",
        latest: None,
        oldest: None,
        notes: &[],
        walk_ends_early: false,
    },
];

#[test]
fn xmltree_equals_aapt2() {
    let all = listed();
    assert!(all.len() >= 22, "{}", all.len());
    for l in &all {
        let doc = Axml::parse(&l.document, &Limits::NONE).unwrap();
        let refused = doc.android_refusal(Platform::LATEST);
        let aapt2_refused = l
            .errors
            .as_deref()
            .is_some_and(|e| e.contains("failed to parse file as binary XML"));
        assert_eq!(refused.is_some(), aapt2_refused, "{}: {refused:?}", l.name);
        if aapt2_refused {
            assert!(l.listing.is_empty(), "{}", l.name);
            continue;
        }
        let mut text = String::new();
        let result = doc.write_xmltree(Platform::LATEST, &mut text);
        assert_eq!(text, l.listing, "{}", l.name);
        // aapt2 warns where its walk ends early.
        let warned = l.errors.as_deref().is_some_and(|e| {
            e.contains("W ResourceType: Bad XML block") || e.contains("header size")
        });
        assert_eq!(result.is_err(), warned, "{}: {result:?}", l.name);
        let mut xml = String::new();
        let written = doc.write_xml(&NoNames, &mut xml);
        assert_eq!(
            written.is_err(),
            doc.events().any(|e| e.is_err()),
            "{}",
            l.name
        );
        assert!(xml.starts_with("<?xml"), "{}", l.name);
    }
}

#[test]
fn clean_documents_have_no_notes() {
    for l in listed()
        .iter()
        .filter(|l| l.name.starts_with("axml.apk") || l.name.starts_with("hello.apk"))
    {
        let doc = Axml::parse(&l.document, &Limits::NONE).unwrap();
        assert_eq!(all_notes(&doc), [], "{}", l.name);
        for api in [21, 24, 28, 35, 37] {
            assert_eq!(doc.android_refusal(Platform::api(api)), None, "{}", l.name);
        }
    }
}

#[test]
fn tampered_documents_as_registered() {
    let all = listed();
    let tampered: Vec<_> = all
        .iter()
        .filter(|l| l.name.starts_with("tamper.apk@"))
        .collect();
    assert_eq!(tampered.len(), CASES.len());
    for case in CASES {
        let l = tampered
            .iter()
            .find(|l| l.name == format!("tamper.apk@tamper@{}.xml.xmltree.txt", case.name))
            .unwrap();
        let doc = Axml::parse(&l.document, &Limits::NONE).unwrap();
        assert_eq!(
            doc.android_refusal(Platform::LATEST),
            case.latest,
            "{}",
            case.name
        );
        assert_eq!(
            doc.android_refusal(Platform::api(21)),
            case.oldest,
            "{}",
            case.name
        );
        assert_eq!(all_notes(&doc), case.notes, "{}", case.name);
        let ends = doc.events_for(Platform::LATEST).any(|e| e.is_err());
        assert_eq!(ends, case.walk_ends_early, "{}", case.name);
    }
}

#[test]
fn stride_below_20_is_read_before_android_17() {
    let all = listed();
    let l = all
        .iter()
        .find(|l| l.name.contains("attr-size-16"))
        .unwrap();
    let doc = Axml::parse(&l.document, &Limits::NONE).unwrap();
    // Android 16 reads the element; Android 17 ends the walk there.
    assert!(doc.events_for(Platform::api(36)).all(|e| e.is_ok()));
    let mut events = doc.events_for(Platform::LATEST);
    assert!(events.any(|e| e.is_err()));
    assert_eq!(events.fault().map(|f| f.1), Some(NodeFault::AttributeSize));
    let refused = doc
        .events()
        .filter_map(Result::ok)
        .filter_map(|e| match e {
            apkscope::axml::Event::StartElement(e) => e.android_refusal(Platform::LATEST),
            _ => None,
        })
        .count();
    assert_eq!(refused, 1);
}
