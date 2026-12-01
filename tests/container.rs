//! The 041 container fixture (`tests/samples/container/`, stage `container`
//! of `build.sh`): each entry's header against `dexdump -f`, each entry's
//! classes and members against the same program built as separate files, the
//! digests, and the notes of a container misread or tampered with.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items
)]

use std::collections::BTreeMap;

use apkscope::{
    Dex, Limits, NoteKind, Notes,
    dex::{container::DexContainer, header::Version},
};

fn read(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/samples/container/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

/// The header fields of each entry, from the listing.
fn listed_headers() -> Vec<BTreeMap<String, String>> {
    let text = String::from_utf8(read("container.dex.dexdump-f.txt")).unwrap();
    let mut out: Vec<BTreeMap<String, String>> = Vec::new();
    for line in text.lines() {
        if line.starts_with("Opened") {
            out.push(BTreeMap::new());
        } else if let Some((k, v)) = line.split_once(':') {
            out.last_mut()
                .unwrap()
                .insert(k.trim().into(), v.trim().into());
        }
    }
    out
}

/// A class: its descriptor and the name and access flags of every method.
type ClassShape = (Vec<u8>, Vec<(Vec<u8>, u32)>);

/// The classes of a file.
fn shape(dex: &Dex<'_>) -> Vec<ClassShape> {
    dex.classes()
        .map(|c| {
            let data = c.data().unwrap().unwrap();
            let methods = data
                .methods()
                .map(|m| {
                    let m = m.unwrap();
                    let r = dex.method(m.index).unwrap();
                    (
                        dex.string(r.id().name_idx()).unwrap().raw().to_vec(),
                        m.access_flags.bits(),
                    )
                })
                .collect();
            (c.descriptor().unwrap().raw().to_vec(), methods)
        })
        .collect()
}

#[test]
fn entries_equal_the_listing_and_the_separate_build() {
    let data = read("container.dex");
    let (container, notes) = DexContainer::parse_with(&data, &Limits::NONE).unwrap();
    assert!(notes.is_empty(), "{notes:?}");
    let entries: Vec<Dex<'_>> = container.entries().map(|e| e.unwrap()).collect();
    let listed = listed_headers();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries.len(), listed.len());
    for (dex, want) in entries.iter().zip(&listed) {
        let h = dex.header();
        assert_eq!(dex.version(), Version::V041);
        assert_eq!(format!("{:08x}", h.checksum()), want["checksum"]);
        assert_eq!(h.checksum(), dex.computed_checksum());
        assert_eq!(h.signature(), dex.computed_signature());
        let num = |k: &str| {
            want[k]
                .split_whitespace()
                .next()
                .unwrap()
                .parse::<u32>()
                .unwrap()
        };
        assert_eq!(h.container_size(), Some(num("container_size")));
        assert_eq!(h.header_offset(), Some(num("header_off")));
        assert_eq!(h.file_size(), num("file_size"));
        assert_eq!(h.string_ids_off(), num("string_ids_off"));
        assert_eq!(h.class_defs_size(), num("class_defs_size"));
        assert_eq!(dex.data_start(), 0, "offsets are container-relative");
        let mut audit = Notes::new(&Limits::NONE);
        dex.audit(&Limits::NONE, &mut audit);
        assert!(audit.is_empty(), "{audit:?}");
    }
    // The first entry's string table lies in the second's range: shared.
    let first = &entries[0];
    assert!(first.header().string_ids_off() >= first.header().file_size());
    assert!(!first.strings().is_empty());
    // Each entry holds what the separate build put in each file.
    for (dex, split) in entries.iter().zip(["split1.dex", "split2.dex"]) {
        let bytes = read(split);
        let separate = Dex::parse(&bytes).unwrap();
        assert_eq!(shape(dex), shape(&separate), "{split}");
    }
    assert_eq!(
        container.get(1).unwrap().header().header_offset(),
        Some(first.header().file_size())
    );
    assert!(container.get(2).is_err());
}

#[test]
fn a_container_read_as_one_file_notes_the_rest() {
    let data = read("container.dex");
    let (dex, notes) = Dex::parse_with(&data, &Limits::NONE).unwrap();
    let n = notes
        .iter()
        .find(|n| n.kind == NoteKind::MoreContainerEntries)
        .unwrap();
    assert_eq!(n.declared, u64::from(dex.header().file_size()));
    assert_eq!(n.actual, data.len() as u64);
}

#[test]
fn a_wrong_header_offset_is_a_note() {
    let mut data = read("container.dex");
    let second = Dex::parse(&data).unwrap().header().file_size() as usize;
    data[second + 0x74..second + 0x78].copy_from_slice(&0_u32.to_le_bytes());
    let (_, notes) = DexContainer::parse_with(&data, &Limits::NONE).unwrap();
    let n = notes
        .iter()
        .find(|n| n.kind == NoteKind::HeaderOffsetDiffers)
        .unwrap();
    assert_eq!(
        (n.offset, n.declared, n.actual),
        (second + 0x74, 0, second as u64)
    );
}

#[test]
fn a_plain_file_is_a_container_of_one() {
    let data = std::fs::read(format!(
        "{}/tests/samples/dex/d8-api28.dex",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let c = DexContainer::parse(&data).unwrap();
    assert_eq!(c.entries().count(), 1);
    assert_eq!(c.first().version(), Version::V039);
}
