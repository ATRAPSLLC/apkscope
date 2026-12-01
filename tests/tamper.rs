//! Mutations of the clean fixtures, applied in process, one per test: each
//! asserts the note it must yield and that the content still reads.
//!
//! The mutations rewrite the bytes from the formats' own layouts (ZIP
//! APPNOTE records, the DEX header, the binary XML chunks), independently
//! of the crate, and repair the checks a mutation would otherwise also
//! break (DEX checksum and SHA-1), so each test sees one disagreement.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items,
    clippy::cast_possible_truncation,
    reason = "tests"
)]

use std::path::Path;

use apkscope::{
    Axml, Dex, Limits, Manifest, NoteKind, Notes, Zip,
    manifest::{NoTable, write_lite_string},
};
use sha1::{Digest, Sha1};

fn sample(path: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/samples")
            .join(path),
    )
    .unwrap()
}

fn u16_at(d: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes(d[at..at + 2].try_into().unwrap()))
}

fn u32_at(d: &[u8], at: usize) -> usize {
    u32::from_le_bytes(d[at..at + 4].try_into().unwrap()) as usize
}

fn put32(d: &mut [u8], at: usize, v: usize) {
    d[at..at + 4].copy_from_slice(&(v as u32).to_le_bytes());
}

fn put16(d: &mut [u8], at: usize, v: usize) {
    d[at..at + 2].copy_from_slice(&(v as u16).to_le_bytes());
}

// ZIP: records as APPNOTE 4.3.7, 4.3.12 and 4.3.16 lay them out.

/// The offset of the end of central directory record (no comment).
fn eocd(d: &[u8]) -> usize {
    (0..=d.len() - 22)
        .rev()
        .find(|&i| d[i..i + 4] == *b"PK\x05\x06")
        .unwrap()
}

/// The offsets of the central directory records.
fn central_records(d: &[u8]) -> Vec<usize> {
    let e = eocd(d);
    let mut at = u32_at(d, e + 16);
    let mut out = Vec::new();
    for _ in 0..u16_at(d, e + 10) {
        assert_eq!(&d[at..at + 4], b"PK\x01\x02");
        out.push(at);
        at += 46 + u16_at(d, at + 28) + u16_at(d, at + 30) + u16_at(d, at + 32);
    }
    out
}

/// The local header offset of the first entry.
fn first_local(d: &[u8]) -> usize {
    u32_at(d, central_records(d)[0] + 42)
}

/// Parses `d`, asserts `kind` among its notes, and that every entry still
/// reads with the checksum it states.
fn zip_with(d: &[u8], kind: NoteKind) -> Vec<NoteKind> {
    let zip = Zip::parse(d, &Limits::NONE).unwrap();
    let kinds: Vec<NoteKind> = zip.notes().iter().map(|n| n.kind).collect();
    assert!(kinds.contains(&kind), "{kind:?} not in {kinds:?}");
    let mut scratch = Vec::new();
    for e in zip.entries() {
        let read = zip.read(&e, &mut scratch, &Limits::NONE).unwrap();
        std::hint::black_box(read.data.len());
    }
    kinds
}

fn apk() -> Vec<u8> {
    let d = sample("hello/hello.apk");
    assert!(Zip::parse(&d, &Limits::NONE).unwrap().notes().is_empty());
    d
}

#[test]
fn janus_style_dex_prefix() {
    // A DEX file before the archive, the central directory and its end
    // record moved by its length: the archive reads, and so does the DEX.
    let dex = sample("hello/classes.dex");
    let clean = apk();
    let mut d = dex.clone();
    d.extend_from_slice(&clean);
    for r in central_records(&clean) {
        let at = dex.len() + r + 42;
        let v = u32_at(&d, at) + dex.len();
        put32(&mut d, at, v);
    }
    let e = dex.len() + eocd(&clean);
    let v = u32_at(&d, e + 16) + dex.len();
    put32(&mut d, e + 16, v);
    zip_with(&d, NoteKind::PrefixData);
    let prefix = Dex::parse(&d[..dex.len()]).unwrap();
    assert_eq!(
        prefix.classes().count(),
        Dex::parse(&dex).unwrap().classes().count()
    );
}

#[test]
fn trailing_data_comment_and_extra_end_record() {
    let clean = apk();
    let mut d = clean.clone();
    d.extend_from_slice(b"trailing");
    zip_with(&d, NoteKind::TrailingData);
    // A comment of 8 bytes.
    let mut d = clean.clone();
    let e = eocd(&d);
    put16(&mut d, e + 20, 8);
    d.extend_from_slice(b"comment!");
    zip_with(&d, NoteKind::EocdComment);
    // A second end record inside the comment.
    let mut d = clean.clone();
    let record = d[e..e + 22].to_vec();
    put16(&mut d, e + 20, 22);
    d.extend_from_slice(&record);
    zip_with(&d, NoteKind::ExtraEocd);
}

#[test]
fn local_headers_disagreeing_with_the_directory() {
    let clean = apk();
    let local = first_local(&clean);
    // A local header without a data descriptor (flag bit 3): only then are
    // its sizes and checksum compared, as Android compares them.
    let plain = central_records(&clean)
        .into_iter()
        .map(|r| u32_at(&clean, r + 42))
        .find(|&l| u16_at(&clean, l + 6) & 8 == 0)
        .unwrap();
    // Each field of the local header (APPNOTE 4.3.7): flags 6, method 8,
    // crc 14, compressed size 18, the name at 30.
    for (header, at, kind) in [
        (local, 6, NoteKind::LocalFlagsDiffers),
        (local, 8, NoteKind::LocalMethodDiffers),
        (plain, 14, NoteKind::LocalCrcDiffers),
        (plain, 18, NoteKind::LocalSizeDiffers),
    ] {
        let mut d = clean.clone();
        d[header + at] ^= 0x10;
        let zip = Zip::parse(&d, &Limits::NONE).unwrap();
        assert!(zip.notes().iter().any(|n| n.kind == kind), "{kind:?}");
    }
    let mut d = clean.clone();
    d[local + 30] ^= 0x20;
    zip_with(&d, NoteKind::LocalNameDiffers);
}

#[test]
fn directory_fields() {
    let clean = apk();
    let records = central_records(&clean);
    // An unknown method and the encryption flag in the directory.
    let mut d = clean.clone();
    put16(&mut d, records[0] + 10, 99);
    let zip = Zip::parse(&d, &Limits::NONE).unwrap();
    assert!(
        zip.notes()
            .iter()
            .any(|n| n.kind == NoteKind::UnknownMethod)
    );
    let mut d = clean.clone();
    d[records[0] + 8] |= 1;
    let zip = Zip::parse(&d, &Limits::NONE).unwrap();
    assert!(
        zip.notes()
            .iter()
            .any(|n| n.kind == NoteKind::EncryptedFlag)
    );
    // The end record's counts and size.
    let e = eocd(&clean);
    // One more record declared than the directory holds (both counts, as
    // the total one is what Android walks).
    let mut d = clean.clone();
    for at in [8, 10] {
        let n = u16_at(&d, e + at);
        put16(&mut d, e + at, n + 1);
    }
    let zip = Zip::parse(&d, &Limits::NONE).unwrap();
    assert!(
        zip.notes()
            .iter()
            .any(|n| n.kind == NoteKind::DirectoryCountDiffers)
    );
    let mut d = clean.clone();
    let size = u32_at(&d, e + 12);
    put32(&mut d, e + 12, size + 4);
    let zip = Zip::parse(&d, &Limits::NONE).unwrap();
    assert!(
        zip.notes()
            .iter()
            .any(|n| n.kind == NoteKind::DirectorySizeDiffers)
    );
}

#[test]
fn duplicate_entries() {
    // A copy of the first central record appended to the directory, the
    // end record's counts and size raised to match.
    let clean = apk();
    let records = central_records(&clean);
    let a = records[0];
    let len = 46 + u16_at(&clean, a + 28) + u16_at(&clean, a + 30) + u16_at(&clean, a + 32);
    let e = eocd(&clean);
    let mut d = clean[..e].to_vec();
    d.extend_from_slice(&clean[a..a + len]);
    let new_e = d.len();
    d.extend_from_slice(&clean[e..]);
    for at in [8, 10] {
        let n = u16_at(&d, new_e + at);
        put16(&mut d, new_e + at, n + 1);
    }
    let size = u32_at(&d, new_e + 12);
    put32(&mut d, new_e + 12, size + len);
    let kinds = zip_with(&d, NoteKind::DuplicateName);
    assert!(!kinds.contains(&NoteKind::DirectoryCountDiffers));
    let zip = Zip::parse(&d, &Limits::NONE).unwrap();
    let name = &clean[a + 46..a + 46 + u16_at(&clean, a + 28)];
    assert_eq!(zip.all_by_name(name).count(), 2);
}

// DEX: the header as `DexFile::Header` lays it out.

/// Rewrites the SHA-1 (over bytes 32 on) and the Adler-32 (over bytes 12
/// on) of a DEX file.
fn reseal(d: &mut [u8]) {
    let sha = Sha1::digest(&d[32..]);
    d[12..32].copy_from_slice(&sha);
    let (mut a, mut b) = (1_u32, 0_u32);
    for &x in &d[12..] {
        a = (a + u32::from(x)) % 65521;
        b = (b + a) % 65521;
    }
    d[8..12].copy_from_slice(&((b << 16) | a).to_le_bytes());
}

/// Parses and audits `d`, asserts `kind` among its notes, and that every
/// class still reads.
fn dex_with(d: &[u8], kind: NoteKind) {
    let limits = Limits::NONE;
    let (dex, mut notes) = Dex::parse_with(d, &limits).unwrap();
    dex.audit(&limits, &mut notes);
    let kinds: Vec<NoteKind> = notes.iter().map(|n| n.kind).collect();
    assert!(kinds.contains(&kind), "{kind:?} not in {kinds:?}");
    for class in dex.classes() {
        class.descriptor().unwrap();
    }
}

fn clean_dex() -> Vec<u8> {
    let d = sample("dex/d8-api26.dex");
    let (dex, mut notes) = Dex::parse_with(&d, &Limits::NONE).unwrap();
    dex.audit(&Limits::NONE, &mut notes);
    assert!(
        notes.is_empty(),
        "{:?}",
        notes.iter().map(|n| n.kind).collect::<Vec<_>>()
    );
    d
}

#[test]
fn dex_checksum_and_signature() {
    // The checksum alone.
    let mut d = clean_dex();
    d[8] ^= 1;
    dex_with(&d, NoteKind::ChecksumMismatch);
    // The SHA-1 alone: the checksum repaired over it.
    let mut d = clean_dex();
    d[12] ^= 1;
    let (mut a, mut b) = (1_u32, 0_u32);
    for &x in &d[12..] {
        a = (a + u32::from(x)) % 65521;
        b = (b + a) % 65521;
    }
    d[8..12].copy_from_slice(&((b << 16) | a).to_le_bytes());
    dex_with(&d, NoteKind::SignatureMismatch);
}

#[test]
fn dex_header_fields() {
    // The file size, resealed.
    let mut d = clean_dex();
    let n = u32_at(&d, 32);
    put32(&mut d, 32, n + 4);
    reseal(&mut d);
    dex_with(&d, NoteKind::FileSizeDiffers);
    // More string ids than fit: clamped.
    let mut d = clean_dex();
    put32(&mut d, 56, 0x0fff_ffff);
    reseal(&mut d);
    dex_with(&d, NoteKind::SectionClamped);
    // The type ids moved onto the string ids: overlapping sections.
    let mut d = clean_dex();
    let strings = u32_at(&d, 60);
    put32(&mut d, 68, strings);
    reseal(&mut d);
    let (dex, mut notes) = Dex::parse_with(&d, &Limits::NONE).unwrap();
    dex.audit(&Limits::NONE, &mut notes);
    assert!(notes.iter().any(|n| matches!(
        n.kind,
        NoteKind::SectionOverlap | NoteKind::MapDisagreesWithHeader
    )));
}

#[test]
fn dex_truncated_code() {
    // The first code item's instruction count raised past the file: the
    // walk clamps it and the class list still reads.
    let d0 = clean_dex();
    let dex = Dex::parse(&d0).unwrap();
    let code_off = dex
        .classes()
        .filter_map(|c| c.data().ok().flatten())
        .flat_map(|data| data.methods().flatten().collect::<Vec<_>>())
        .find(|m| m.code_off != 0)
        .unwrap()
        .code_off as usize;
    let mut d = d0.clone();
    put32(&mut d, code_off + 12, 0x00ff_ffff);
    reseal(&mut d);
    dex_with(&d, NoteKind::InsnsSizeClamped);
}

#[test]
fn v41_container_holds_more_entries() {
    let d = sample("container/container.dex");
    let (_, notes) = Dex::parse_with(&d, &Limits::NONE).unwrap();
    assert!(
        notes
            .iter()
            .any(|n| n.kind == NoteKind::MoreContainerEntries)
    );
}

// Binary XML: the manifest of hello.apk.

fn manifest_xml() -> Vec<u8> {
    let apk = apk();
    let zip = Zip::parse(&apk, &Limits::NONE).unwrap();
    let e = zip.by_name(b"AndroidManifest.xml").unwrap();
    let mut scratch = Vec::new();
    zip.read(&e, &mut scratch, &Limits::NONE)
        .unwrap()
        .data
        .to_vec()
}

/// The values the manifest gives: package, versionCode, versionName.
fn manifest_values(d: &[u8]) -> Vec<String> {
    let doc = Axml::parse(d, &Limits::NONE).unwrap();
    let m = Manifest::new(&doc).unwrap();
    [m.package(), m.version_code(), m.version_name()]
        .into_iter()
        .map(|a| {
            let mut s = String::new();
            write_lite_string(&a.unwrap(), &mut s).unwrap();
            s
        })
        .collect()
}

/// The offset of the first element start node with attributes.
fn first_element(d: &[u8]) -> usize {
    let mut at = 8;
    loop {
        let t = u16_at(d, at);
        if t == 0x0102 && u16_at(d, at + 16 + 12) > 0 {
            return at;
        }
        at += u32_at(d, at + 4);
    }
}

/// Rebuilds the element at `el` with `pad` bytes before its attributes
/// and `gap` bytes after each, so its attributes still lie in the node,
/// with the node and file sizes raised to match.
fn respace(d: &[u8], el: usize, pad: usize, gap: usize) -> Vec<u8> {
    let ext = el + 16;
    let start = u16_at(d, ext + 8);
    let stride = u16_at(d, ext + 10);
    let count = u16_at(d, ext + 12);
    let node_end = el + u32_at(d, el + 4);
    let mut out = d[..ext + start].to_vec();
    out.resize(out.len() + pad, 0);
    for k in 0..count {
        let at = ext + start + k * stride;
        out.extend_from_slice(&d[at..at + stride]);
        out.resize(out.len() + gap, 0);
    }
    let attrs_end = ext + start + count * stride;
    out.extend_from_slice(&d[attrs_end..]);
    let grow = pad + gap * count;
    put16(&mut out, ext + 8, start + pad);
    put16(&mut out, ext + 10, stride + gap);
    put32(&mut out, el + 4, node_end - el + grow);
    let total = u32_at(&out, 4);
    put32(&mut out, 4, total + grow);
    out
}

#[test]
fn attribute_size_and_start_tricks() {
    let clean = manifest_xml();
    let el = first_element(&clean);
    let audit = |d: &[u8]| {
        let doc = Axml::parse(d, &Limits::NONE).unwrap();
        assert!(doc.events().all(|e| e.is_ok()));
        let mut notes = Notes::new(&Limits::NONE);
        doc.audit(&mut notes);
        notes.iter().map(|n| n.kind).collect::<Vec<_>>()
    };
    assert!(audit(&clean).is_empty());
    let before = manifest_values(&clean);
    // Attributes 24 bytes apart.
    let d = respace(&clean, el, 0, 4);
    assert_eq!(audit(&d), [NoteKind::AttributeSize]);
    assert_eq!(manifest_values(&d), before);
    // Attributes from byte 24 of the extension.
    let d = respace(&clean, el, 4, 0);
    assert_eq!(audit(&d), [NoteKind::AttributeStart]);
    assert_eq!(manifest_values(&d), before);
}

/// What the manifest gives by resource id: the permission names and the
/// SDK levels of `uses-sdk`.
fn by_id(d: &[u8]) -> (Vec<String>, Option<i32>, Option<i32>) {
    let doc = Axml::parse(d, &Limits::NONE).unwrap();
    let m = Manifest::new(&doc).unwrap();
    let perms = m
        .uses_permissions()
        .map(|p| {
            let mut s = String::new();
            write_lite_string(&p.unwrap().name().unwrap(), &mut s).unwrap();
            s
        })
        .collect();
    (
        perms,
        m.min_sdk(&NoTable).unwrap(),
        m.target_sdk(&NoTable).unwrap(),
    )
}

#[test]
fn blanked_attribute_names_read_the_same_values_by_id() {
    // Every attribute name string with a resource id emptied: what the
    // platform reads by id is unchanged.
    let clean = manifest_xml();
    let before = by_id(&clean);
    assert!(!before.0.is_empty() && before.1.is_some());
    let mut d = clean.clone();
    let pool = 8;
    let utf8 = u32_at(&d, pool + 16) & 0x100 != 0;
    let strings = pool + u32_at(&d, pool + 20);
    let map = pool + u32_at(&d, pool + 4);
    assert_eq!(u16_at(&d, map), 0x0180);
    let ids = (u32_at(&d, map + 4) - 8) / 4;
    for i in 0..ids {
        let at = strings + u32_at(&d, pool + 28 + 4 * i);
        if utf8 {
            // Both lengths zero, then the terminating NUL.
            d[at..at + 3].fill(0);
        } else {
            put16(&mut d, at, 0);
            put16(&mut d, at + 2, 0);
        }
    }
    assert_ne!(d, clean);
    assert_eq!(by_id(&d), before);
}

/// A one-entry archive (APPNOTE 4.3.7, 4.3.12, 4.3.16) holding `data`
/// stored under `name`, with `method` and `compressed` as the headers'
/// method and compressed size, and the true size and CRC-32.
fn one_entry(name: &[u8], data: &[u8], method: u16, compressed: u32) -> Vec<u8> {
    let crc = {
        let mut h = flate2::Crc::new();
        h.update(data);
        h.sum()
    };
    let header = |sig: &[u8], central: bool| {
        let mut h = sig.to_vec();
        if central {
            h.extend_from_slice(&20_u16.to_le_bytes());
        }
        h.extend_from_slice(&20_u16.to_le_bytes());
        h.extend_from_slice(&0_u16.to_le_bytes());
        h.extend_from_slice(&method.to_le_bytes());
        h.extend_from_slice(&[0; 4]);
        h.extend_from_slice(&crc.to_le_bytes());
        h.extend_from_slice(&compressed.to_le_bytes());
        h.extend_from_slice(&(data.len() as u32).to_le_bytes());
        h.extend_from_slice(&(name.len() as u16).to_le_bytes());
        h.extend_from_slice(&0_u16.to_le_bytes());
        if central {
            // Comment length, disk, internal and external attributes, then
            // the local header's offset.
            h.extend_from_slice(&[0; 10]);
            h.extend_from_slice(&0_u32.to_le_bytes());
        }
        h.extend_from_slice(name);
        h
    };
    let mut d = header(b"PK\x03\x04", false);
    d.extend_from_slice(data);
    let cd = d.len();
    d.extend_from_slice(&header(b"PK\x01\x02", true));
    let cd_size = d.len() - cd;
    d.extend_from_slice(b"PK\x05\x06");
    d.extend_from_slice(&[0; 4]);
    d.extend_from_slice(&1_u16.to_le_bytes());
    d.extend_from_slice(&1_u16.to_le_bytes());
    d.extend_from_slice(&(cd_size as u32).to_le_bytes());
    d.extend_from_slice(&(cd as u32).to_le_bytes());
    d.extend_from_slice(&0_u16.to_le_bytes());
    d
}

#[test]
fn badpack_entry_reads_as_android_reads_it() {
    // The manifest stored, under an unknown method and a false compressed
    // size: Android's resource reader maps its uncompressed size from the
    // data's start from Android 9, inflates it before, and extraction
    // refuses the method.
    use apkscope::{
        Platform,
        zip::{AndroidReader, Data},
    };
    let xml = manifest_xml();
    let before = manifest_values(&xml);
    for compressed in [0, 17, (xml.len() / 3) as u32] {
        let d = one_entry(b"AndroidManifest.xml", &xml, 10361, compressed);
        let zip = Zip::parse(&d, &Limits::NONE).unwrap();
        let e = zip.by_name(b"AndroidManifest.xml").unwrap();
        let mut scratch = Vec::new();
        let read = zip.read(&e, &mut scratch, &Limits::NONE).unwrap();
        assert!(matches!(read.data, Data::Stored(_)) && read.crc_matches);
        assert_eq!(manifest_values(&read.data), before);
        let mut scratch = Vec::new();
        let read = zip
            .read_as(
                &e,
                Platform::api(37),
                AndroidReader::Resources,
                &mut scratch,
                &Limits::NONE,
            )
            .unwrap();
        assert_eq!(&*read.data, &xml[..]);
        // Before Android 9 the bytes are inflated: an error, or not the
        // manifest (its first byte, 0x03, starts a valid final block).
        let mut scratch = Vec::new();
        let old = zip.read_as(
            &e,
            Platform::api(27),
            AndroidReader::Resources,
            &mut scratch,
            &Limits::NONE,
        );
        assert!(old.map_or(true, |r| *r.data != xml[..]));
        let mut scratch = Vec::new();
        assert!(matches!(
            zip.read_as(
                &e,
                Platform::api(37),
                AndroidReader::Extraction,
                &mut scratch,
                &Limits::NONE
            ),
            Err(apkscope::Error::Unsupported { .. })
        ));
    }
    // A true stored entry whose uncompressed size runs past the archive.
    let mut d = one_entry(b"AndroidManifest.xml", &xml, 10361, 0);
    let usize_at = 22;
    let past = (d.len() * 2) as u32;
    d[usize_at..usize_at + 4].copy_from_slice(&past.to_le_bytes());
    let cd = u32_at(&d, eocd(&d) + 16);
    d[cd + 24..cd + 28].copy_from_slice(&past.to_le_bytes());
    let zip = Zip::parse(&d, &Limits::NONE).unwrap();
    let e = zip.by_name(b"AndroidManifest.xml").unwrap();
    let mut scratch = Vec::new();
    assert!(matches!(
        zip.read_as(
            &e,
            Platform::api(37),
            AndroidReader::Resources,
            &mut scratch,
            &Limits::NONE
        ),
        Err(apkscope::Error::OutOfBounds { .. })
    ));
}

#[test]
fn misaimed_map_and_class_data() {
    // The container with 2,857 bytes of its own start prepended and no
    // offset moved (a fuzzer input that took 50 s): the map list is read
    // from other bytes and names section types many times over. Each
    // repeat is noted and walked once, and the file still reads.
    let d0 = sample("container/container.dex");
    let mut d = d0[..2857].to_vec();
    d.extend_from_slice(&d0);
    dex_with(&d, NoteKind::MapDuplicateType);
}

#[test]
fn shared_long_lists_stop_at_the_audit_budget() {
    // The container with its proto_ids_size raised to 0x7f070041 (a fuzzer
    // input that ran past 300 s): tens of thousands of prototypes over
    // arbitrary bytes share long parameter lists. With a step budget the
    // audit compares them up to the budget, says so, and ends.
    let mut d = sample("container/container.dex");
    put32(&mut d, 72, 0x7f07_0041);
    let dex = Dex::parse(&d).unwrap();
    let limits = Limits::NONE.with_audit_steps(1 << 20);
    let mut notes = Notes::new(&Limits::NONE);
    dex.audit(&limits, &mut notes);
    let stop = notes
        .iter()
        .find(|n| n.kind == NoteKind::AuditIncomplete)
        .unwrap();
    assert_eq!(stop.declared, 1 << 20);
}
