//! Every ZIP fixture read by apkscope against its recorded `unzip -Zv`
//! listing: the end record, and per entry the name, local header offset,
//! method, CRC-32, sizes, field lengths and the data descriptor flag. Every
//! entry is read and its CRC-32 checked.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items
)]

use std::path::Path;

use apkscope::{
    Limits, NoteKind, Platform, Zip,
    zip::{Method, records::FLAG_DATA_DESCRIPTOR},
};

#[derive(Debug, Default)]
struct Listed {
    name: Vec<u8>,
    local: u64,
    method: String,
    crc: u32,
    compressed: u64,
    uncompressed: u64,
    name_len: u16,
    extra_len: u16,
    comment_len: u16,
    descriptor: bool,
}

#[derive(Debug, Default)]
struct Listing {
    size: u64,
    eocd: u64,
    entries: u64,
    cd_size: u64,
    cd_offset: u64,
    comment: bool,
    items: Vec<Listed>,
}

/// The first number of a value: `8537 (0000000000002159h)` or `00000000`.
fn first_number(s: &str) -> u64 {
    s.split_whitespace().next().unwrap().parse().unwrap()
}

fn parse_listing(text: &[u8]) -> Listing {
    let lines: Vec<&[u8]> = text.split(|&b| b == b'\n').collect();
    let s = |l: &[u8]| String::from_utf8_lossy(l).into_owned();
    let mut l = Listing::default();
    let mut i = 0;
    while i < lines.len() {
        let line = s(lines[i]);
        let t = line.trim();
        let val = |t: &str| {
            t.split_once(':')
                .map(|(_, v)| v.trim().to_string())
                .unwrap_or_default()
        };
        if t.starts_with("Zip archive file size:") {
            l.size = first_number(&val(t));
        } else if t.starts_with("Actual end-cent-dir record offset:") {
            l.eocd = first_number(&val(t));
        } else if t.starts_with("central directory contains")
            || t.contains("central directory contains")
        {
            let n = t
                .split("contains ")
                .nth(1)
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap();
            l.entries = n.parse().unwrap();
        } else if t.starts_with("The central directory is") {
            l.cd_size = t.split_whitespace().nth(4).unwrap().parse().unwrap();
        } else if t.starts_with("is ") && t.contains("from the beginning")
            || t.starts_with("is ") && t.ends_with(").") && l.cd_offset == 0 && l.cd_size > 0
        {
            l.cd_offset = t.split_whitespace().nth(1).unwrap().parse().unwrap();
        } else if t == "The zipfile comment is:" || t.starts_with("The zipfile comment is") {
            l.comment = true;
        } else if t.starts_with("Central directory entry #") {
            // The name is the first non-empty line after the dashes that is
            // not the "extra bytes" remark.
            let mut j = i + 2;
            while lines[j].is_empty() || s(lines[j]).trim().starts_with("There are an extra") {
                j += 1;
            }
            let raw = lines[j];
            let name = raw.strip_prefix(b"  ").unwrap_or(raw).to_vec();
            l.items.push(Listed {
                name,
                ..Listed::default()
            });
            i = j;
        } else if let Some(item) = l.items.last_mut() {
            if t.starts_with("offset of local header from start of archive:") {
                item.local = first_number(&val(t));
            } else if t.starts_with("compression method:") {
                item.method = val(t);
            } else if t.starts_with("32-bit CRC value (hex):") {
                item.crc = u32::from_str_radix(&val(t), 16).unwrap();
            } else if t.starts_with("compressed size:") {
                item.compressed = first_number(&val(t));
            } else if t.starts_with("uncompressed size:") {
                item.uncompressed = first_number(&val(t));
            } else if t.starts_with("length of filename:") {
                item.name_len = first_number(&val(t)) as u16;
            } else if t.starts_with("length of extra field:") {
                item.extra_len = first_number(&val(t)) as u16;
            } else if t.starts_with("length of file comment:") {
                item.comment_len = first_number(&val(t)) as u16;
            } else if t.starts_with("extended local header:") {
                item.descriptor = val(t) == "yes";
            }
        }
        i += 1;
    }
    l
}

fn check(path: &Path) -> (usize, Vec<NoteKind>) {
    let data = std::fs::read(path).unwrap();
    let listing = std::fs::read(format!("{}.unzip.txt", path.display())).unwrap();
    let want = parse_listing(&listing);
    let ctx = path.display().to_string();
    let zip = Zip::parse(&data, &Limits::NONE).unwrap();
    assert_eq!(want.size, data.len() as u64, "{ctx}");
    // unzip reports the ZIP64 end record as the end record when there is one.
    let end = zip.eocd64().map_or(zip.eocd().offset(), |z| z.offset());
    assert_eq!(end as u64, want.eocd, "{ctx}");
    assert_eq!(zip.len() as u64, want.entries, "{ctx}");
    assert_eq!(zip.directory().len() as u64, want.cd_size, "{ctx}");
    assert_eq!(zip.directory().start as u64, want.cd_offset, "{ctx}");
    assert_eq!(zip.eocd().comment_len() > 0, want.comment, "{ctx}");
    assert_eq!(zip.len(), want.items.len(), "{ctx}");
    let mut scratch = Vec::new();
    for (e, w) in zip.entries().zip(&want.items) {
        let c = e.central();
        assert_eq!(e.name(), &w.name[..], "{ctx}");
        assert_eq!(e.local_offset(), w.local, "{ctx}");
        let method = match e.method() {
            Method::Stored => w.method.starts_with("none"),
            Method::Deflated => w.method.starts_with("deflated"),
            Method::Other(_) => false,
        };
        assert!(method, "{ctx} {}", w.method);
        assert_eq!(e.crc32(), w.crc, "{ctx}");
        assert_eq!(e.compressed_size(), w.compressed, "{ctx}");
        assert_eq!(e.uncompressed_size(), w.uncompressed, "{ctx}");
        assert_eq!(c.name_len(), w.name_len, "{ctx}");
        assert_eq!(c.extra_len(), w.extra_len, "{ctx}");
        assert_eq!(c.comment_len(), w.comment_len, "{ctx}");
        assert_eq!(e.flags() & FLAG_DATA_DESCRIPTOR != 0, w.descriptor, "{ctx}");
        let read = zip.read(&e, &mut scratch, &Limits::NONE).unwrap();
        assert!(read.crc_matches, "{ctx} {}", e.name_str());
        assert_eq!(read.data.len() as u64, e.uncompressed_size(), "{ctx}");
        assert_eq!(e.android_refusal(Platform::LATEST), None, "{ctx}");
    }
    let kinds: Vec<NoteKind> = zip.notes().iter().map(|n| n.kind).collect();
    (zip.len(), kinds)
}

#[test]
fn every_zip_fixture_equals_its_unzip_listing() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/samples");
    let mut total = 0;
    for (rel, notes) in [
        ("hello/hello.apk", &[][..]),
        ("zip/plain.zip", &[]),
        ("zip/comment.zip", &[NoteKind::EocdComment]),
        ("zip/stream.zip", &[]),
        ("zip/zip64.zip", &[]),
        ("zip/zip64local.zip", &[]),
    ] {
        let (n, kinds) = check(&root.join(rel));
        assert_eq!(kinds, notes, "{rel}");
        total += n;
    }
    assert_eq!(total, 5 + 5 + 5 + 5 + 2 + 2);
}

#[test]
fn zip64_is_read_through_its_end_records() {
    let data = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/samples/zip/zip64.zip"
    ))
    .unwrap();
    let zip = Zip::parse(&data, &Limits::NONE).unwrap();
    // Every classic end field is saturated: the values come from ZIP64.
    assert!(zip.eocd().wants_zip64());
    let z64 = zip.eocd64().unwrap();
    assert_eq!(z64.records(), 2);
    assert_eq!(zip.directory().start as u64, z64.cd_offset());
    assert_eq!(zip.by_name(b"zeros.bin").unwrap().uncompressed_size(), 3000);
    // Android reads ZIP64 from 12 (API 31) and refuses it before.
    assert_eq!(zip.android_refusal(Platform::api(31)), None);
    assert_eq!(
        zip.android_refusal(Platform::api(30)),
        Some(apkscope::zip::ArchiveRefusal::Zip64)
    );
}
