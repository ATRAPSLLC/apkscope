//! Tests of the ZIP reader against archives written here byte by byte, each
//! mutation producing one note or one Android refusal.

use std::io::Write;

use flate2::{Compression, write::DeflateEncoder};

use super::*;

/// One entry to write.
struct Spec {
    name: Vec<u8>,
    data: Vec<u8>,
    method: u16,
}

/// A written archive with the offsets of its parts.
struct Built {
    bytes: Vec<u8>,
    locals: Vec<usize>,
    centrals: Vec<usize>,
    eocd: usize,
}

fn spec(name: &str, data: &[u8], method: u16) -> Spec {
    Spec {
        name: name.as_bytes().to_vec(),
        data: data.to_vec(),
        method,
    }
}

/// Writes a plain archive (APPNOTE layout, no descriptors).
fn build(entries: &[Spec]) -> Built {
    let mut out = Vec::new();
    let mut locals = Vec::new();
    let mut meta = Vec::new();
    for e in entries {
        let stored = match e.method {
            8 => {
                let mut z = DeflateEncoder::new(Vec::new(), Compression::default());
                z.write_all(&e.data).unwrap();
                z.finish().unwrap()
            }
            _ => e.data.clone(),
        };
        let crc = crate::hash::crc32(&e.data);
        locals.push(out.len());
        out.extend_from_slice(&records::LOCAL_SIGNATURE.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&e.method.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(stored.len() as u32).to_le_bytes());
        out.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&e.name);
        out.extend_from_slice(&stored);
        meta.push((crc, stored.len() as u32));
    }
    let cd = out.len();
    let mut centrals = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        centrals.push(out.len());
        out.extend_from_slice(&records::CENTRAL_SIGNATURE.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&e.method.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&meta[i].0.to_le_bytes());
        out.extend_from_slice(&meta[i].1.to_le_bytes());
        out.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&[0; 12]);
        out.extend_from_slice(&(locals[i] as u32).to_le_bytes());
        out.extend_from_slice(&e.name);
    }
    let cd_size = out.len() - cd;
    let eocd = out.len();
    out.extend_from_slice(&records::EOCD_SIGNATURE.to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(cd_size as u32).to_le_bytes());
    out.extend_from_slice(&(cd as u32).to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    Built {
        bytes: out,
        locals,
        centrals,
        eocd,
    }
}

fn two() -> Built {
    build(&[
        spec("AndroidManifest.xml", b"<manifest/>", 8),
        spec("classes.dex", b"dex\n035\0rest", 0),
    ])
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn parse(b: &[u8]) -> Zip<'_> {
    Zip::parse(b, &Limits::NONE).unwrap()
}

#[test]
fn reads_a_plain_archive() {
    let a = two();
    let zip = parse(&a.bytes);
    assert!(zip.notes().is_empty(), "{:?}", zip.notes());
    assert_eq!(zip.len(), 2);
    let m = zip.by_name(b"AndroidManifest.xml").unwrap();
    assert_eq!(m.method(), Method::Deflated);
    let mut scratch = Vec::new();
    let read = zip.read(&m, &mut scratch, &Limits::NONE).unwrap();
    assert_eq!(&*read.data, b"<manifest/>");
    assert!(read.crc_matches);
    let d = zip.by_name(b"classes.dex").unwrap();
    let read = zip.read(&d, &mut scratch, &Limits::NONE).unwrap();
    assert!(matches!(read.data, Data::Stored(_)));
    assert_eq!(&*read.data, b"dex\n035\0rest");
    assert_eq!(d.ordinal(), 1);
    assert_eq!(zip.prefix(), b"");
    assert_eq!(zip.android_refusal(Platform::LATEST), None);
    assert_eq!(d.android_refusal(Platform::LATEST), None);
    assert!(zip.by_name(b"missing").is_none());
}

/// **Every end record in the search window is listed, last first.** A
/// comment holding five more records, past the four the notes once kept,
/// lists six, the last one first; the clean archive lists its one.
#[test]
fn every_end_record_is_listed() {
    let a = two();
    let clean = parse(&a.bytes);
    let offsets = |zip: &Zip<'_>| {
        zip.end_records()
            .iter()
            .map(EocdRecord::offset)
            .collect::<Vec<_>>()
    };
    assert_eq!(offsets(&clean), [a.eocd]);

    let mut b = a.bytes.clone();
    let fake = b[a.eocd..].to_vec();
    put16(&mut b, a.eocd + 20, (fake.len() * 5) as u16);
    for _ in 0..5 {
        b.extend_from_slice(&fake);
    }
    let zip = parse(&b);
    let expected: Vec<usize> = (0..6).rev().map(|k| a.eocd + 22 * k).collect();
    assert_eq!(offsets(&zip), expected);
    assert_eq!(zip.last_eocd_signature(), a.eocd + 22 * 5);
}

#[test]
fn end_record_notes_and_refusals() {
    let a = two();
    // Trailing data.
    let mut b = a.bytes.clone();
    b.extend_from_slice(b"junk");
    let zip = parse(&b);
    assert!(zip.notes().contains(NoteKind::TrailingData));
    assert_eq!(
        zip.android_refusal(Platform::LATEST),
        Some(ArchiveRefusal::TrailingData)
    );
    // A comment, and a second end record inside it.
    let mut b = a.bytes.clone();
    let fake = b[a.eocd..].to_vec();
    put16(&mut b, a.eocd + 20, fake.len() as u16);
    b.extend_from_slice(&fake);
    let zip = parse(&b);
    assert!(zip.notes().contains(NoteKind::ExtraEocd));
    // Android takes the last signature, whose record does not end the file:
    // the fake record has a zero comment length, so it ends the file exactly
    // and Android would use it; with a nonzero one it would refuse.
    assert_eq!(zip.eocd().offset(), a.eocd + 22);
    // A plain comment.
    let mut b = a.bytes.clone();
    put16(&mut b, a.eocd + 20, 5);
    b.extend_from_slice(b"hello");
    let zip = parse(&b);
    assert!(zip.notes().contains(NoteKind::EocdComment));
    assert_eq!(zip.android_refusal(Platform::LATEST), None);
    // Disk numbers.
    let mut b = a.bytes.clone();
    put16(&mut b, a.eocd + 4, 1);
    assert!(parse(&b).notes().contains(NoteKind::DiskNumber));
    // No end record at all.
    assert_eq!(
        Zip::parse(b"not a zip", &Limits::NONE).unwrap_err(),
        Error::NotFound {
            what: "zip end of central directory"
        }
    );
}

#[test]
fn directory_count_and_size_disagreements() {
    let a = two();
    let mut b = a.bytes.clone();
    put16(&mut b, a.eocd + 10, 3);
    let zip = parse(&b);
    assert!(zip.notes().contains(NoteKind::DirectoryCountDiffers));
    assert_eq!(zip.len(), 2);
    assert_eq!(
        zip.android_refusal(Platform::LATEST),
        Some(ArchiveRefusal::DirectoryTruncated)
    );
    let mut b = a.bytes.clone();
    put32(&mut b, a.eocd + 12, 1);
    assert!(parse(&b).notes().contains(NoteKind::DirectorySizeDiffers));
    // A limit on the records.
    assert_eq!(
        Zip::parse(&a.bytes, &Limits::NONE.with_zip_entries(1)).unwrap_err(),
        Error::LimitExceeded {
            what: "zip_entries",
            limit: 1
        }
    );
}

#[test]
fn duplicates_are_kept_ranked_and_refused() {
    let a = build(&[spec("a", b"1", 0), spec("b", b"2", 0), spec("a", b"3", 0)]);
    let zip = parse(&a.bytes);
    assert_eq!(zip.notes().count(NoteKind::DuplicateName), 1);
    let all: Vec<_> = zip.all_by_name(b"a").collect();
    assert_eq!(all.len(), 2);
    assert_eq!((all[0].ordinal(), all[0].duplicate_rank()), (0, 0));
    assert_eq!((all[1].ordinal(), all[1].duplicate_rank()), (2, 1));
    assert_eq!(zip.by_name(b"a").unwrap().ordinal(), 0);
    for api in [21, 28, 36] {
        assert_eq!(
            zip.android_refusal(Platform::api(api)),
            Some(ArchiveRefusal::DuplicateName)
        );
    }
}

#[test]
fn local_header_disagreements() {
    let a = two();
    let l = a.locals[1];
    // BadPack-style: a different local method; Android never reads it.
    let mut b = a.bytes.clone();
    put16(&mut b, l + 8, 0x1234);
    let zip = parse(&b);
    assert!(zip.notes().contains(NoteKind::LocalMethodDiffers));
    assert_eq!(
        zip.by_name(b"classes.dex")
            .unwrap()
            .android_refusal(Platform::LATEST),
        None
    );
    // Different local sizes without a data descriptor: refused.
    let mut b = a.bytes.clone();
    put32(&mut b, l + 18, 0xffff);
    let zip = parse(&b);
    assert!(zip.notes().contains(NoteKind::LocalSizeDiffers));
    assert_eq!(
        zip.by_name(b"classes.dex")
            .unwrap()
            .android_refusal(Platform::LATEST),
        Some(EntryRefusal::LocalSizesDiffer)
    );
    // With the descriptor bit set in the local header, the local sizes are
    // not checked, but the descriptor must match from Android 9 on.
    put16(&mut b, l + 6, records::FLAG_DATA_DESCRIPTOR);
    let zip = parse(&b);
    assert!(zip.notes().contains(NoteKind::LocalFlagsDiffers));
    let e = zip.by_name(b"classes.dex").unwrap();
    assert_eq!(e.android_refusal(Platform::api(27)), None);
    assert_eq!(
        e.android_refusal(Platform::api(28)),
        Some(EntryRefusal::DescriptorDiffers)
    );
    // A different CRC and name.
    let mut b = a.bytes.clone();
    put32(&mut b, l + 14, 1);
    assert!(parse(&b).notes().contains(NoteKind::LocalCrcDiffers));
    let mut b = a.bytes.clone();
    b[l + 30] = b'C';
    let zip = parse(&b);
    assert!(zip.notes().contains(NoteKind::LocalNameDiffers));
    assert_eq!(
        zip.by_name(b"classes.dex")
            .unwrap()
            .android_refusal(Platform::LATEST),
        Some(EntryRefusal::LocalNameDiffers)
    );
}

#[test]
fn unknown_methods_and_encryption() {
    let a = two();
    let c = a.centrals[1];
    let mut b = a.bytes.clone();
    put16(&mut b, c + 10, 0x0063);
    put16(&mut b, c + 8, records::FLAG_ENCRYPTED);
    let zip = parse(&b);
    assert!(zip.notes().contains(NoteKind::UnknownMethod));
    assert!(zip.notes().contains(NoteKind::EncryptedFlag));
    let e = zip.by_name(b"classes.dex").unwrap();
    assert_eq!(e.method(), Method::Other(0x63));
    // Equal sizes: the bytes come back as stored.
    let mut scratch = Vec::new();
    assert_eq!(
        &*zip.read(&e, &mut scratch, &Limits::NONE).unwrap().data,
        b"dex\n035\0rest"
    );
    assert_eq!(
        e.effective_method(Platform::LATEST, AndroidReader::Extraction),
        EffectiveMethod::Refused
    );
    assert_eq!(
        e.effective_method(Platform::LATEST, AndroidReader::Resources),
        EffectiveMethod::Stored
    );
    assert_eq!(
        e.effective_method(Platform::api(26), AndroidReader::Resources),
        EffectiveMethod::Deflated
    );
}

#[test]
fn prefixed_archives_gaps_and_overlaps() {
    // Janus-style: data before the first local header (offsets kept absolute).
    let a = two();
    let mut b = b"dex\n035\0".to_vec();
    let shift = b.len();
    b.extend_from_slice(&a.bytes);
    for &c in &a.centrals {
        let at = shift + c + 42;
        let v = u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
        put32(&mut b, at, v + shift as u32);
    }
    let e = shift + a.eocd;
    let v = u32::from_le_bytes(b[e + 16..e + 20].try_into().unwrap());
    put32(&mut b, e + 16, v + shift as u32);
    let zip = parse(&b);
    assert!(
        zip.notes().contains(NoteKind::PrefixData),
        "{:?}",
        zip.notes()
    );
    assert_eq!(zip.prefix(), b"dex\n035\0");
    assert_eq!(zip.android_refusal(Platform::api(27)), None);
    assert_eq!(
        zip.android_refusal(Platform::api(28)),
        Some(ArchiveRefusal::PrefixedArchive)
    );
    // The second entry's local offset moved back into the first's data: overlap.
    let a = two();
    let mut b = a.bytes.clone();
    put32(&mut b, a.centrals[1] + 42, a.locals[0] as u32);
    assert!(parse(&b).notes().contains(NoteKind::OverlappingEntries));
    // Bytes between two entries.
    let a = two();
    let mut b = a.bytes[..a.locals[1]].to_vec();
    b.extend_from_slice(b"GAP!");
    b.extend_from_slice(&a.bytes[a.locals[1]..]);
    put32(&mut b, a.centrals[1] + 4 + 42, a.locals[1] as u32 + 4);
    let cd = a.centrals[0] + 4;
    let e = a.eocd + 4;
    put32(&mut b, e + 16, cd as u32);
    assert!(parse(&b).notes().contains(NoteKind::GapBetweenEntries));
}

#[test]
fn invalid_names_are_refused_from_android_6() {
    let a = build(&[spec("bad\u{0}name", b"x", 0)]);
    let zip = parse(&a.bytes);
    assert_eq!(zip.android_refusal(Platform::api(21)), None);
    assert_eq!(
        zip.android_refusal(Platform::api(23)),
        Some(ArchiveRefusal::InvalidEntryName)
    );
}

#[test]
fn crc_mismatch_is_in_the_result() {
    let a = two();
    let mut b = a.bytes.clone();
    put32(&mut b, a.centrals[1] + 16, 7);
    put32(&mut b, a.locals[1] + 14, 7);
    let zip = parse(&b);
    let e = zip.by_name(b"classes.dex").unwrap();
    let mut scratch = Vec::new();
    let r = zip.read(&e, &mut scratch, &Limits::NONE).unwrap();
    assert!(!r.crc_matches);
    assert_eq!(r.computed_crc, crate::hash::crc32(b"dex\n035\0rest"));
}

#[test]
fn inflate_limits_apply() {
    let a = build(&[spec("big", &vec![0_u8; 100_000], 8)]);
    let zip = parse(&a.bytes);
    let e = zip.by_name(b"big").unwrap();
    let mut scratch = Vec::new();
    assert!(matches!(
        zip.read(&e, &mut scratch, &Limits::NONE.with_inflate_ratio(10)),
        Err(Error::LimitExceeded { .. })
    ));
    assert_eq!(
        zip.read(&e, &mut scratch, &Limits::NONE)
            .unwrap()
            .data
            .len(),
        100_000
    );
}

#[test]
fn crc32_agrees_with_flate2() {
    let data: Vec<u8> = (0..10_000_u32).map(|i| (i * 31) as u8).collect();
    let mut f = flate2::Crc::new();
    f.update(&data);
    assert_eq!(crate::hash::crc32(&data), f.sum());
}
