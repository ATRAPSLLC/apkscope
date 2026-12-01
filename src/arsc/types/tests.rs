use super::*;
use crate::res::value::Value;

/// A type chunk: header (20 + a 64-byte config), the offsets as given, then
/// the entries.
fn type_chunk(id: u8, flags: u8, count: u32, offsets: &[u8], entries: &[u8]) -> Vec<u8> {
    let header = 20 + 64;
    let entries_start = header + offsets.len();
    let size = entries_start + entries.len();
    let mut d = Vec::new();
    d.extend_from_slice(&0x0201_u16.to_le_bytes());
    d.extend_from_slice(&(header as u16).to_le_bytes());
    d.extend_from_slice(&(size as u32).to_le_bytes());
    d.extend_from_slice(&[id, flags, 0, 0]);
    d.extend_from_slice(&count.to_le_bytes());
    d.extend_from_slice(&(entries_start as u32).to_le_bytes());
    let mut config = [0_u8; 64];
    config[0..4].copy_from_slice(&64_u32.to_le_bytes());
    config[14..16].copy_from_slice(&240_u16.to_le_bytes());
    d.extend_from_slice(&config);
    d.extend_from_slice(offsets);
    d.extend_from_slice(entries);
    d
}

/// A simple entry: size 8, flags, key, then an integer value.
fn simple(key: u32, flags: u16, value: u32) -> Vec<u8> {
    let mut e = Vec::new();
    e.extend_from_slice(&8_u16.to_le_bytes());
    e.extend_from_slice(&flags.to_le_bytes());
    e.extend_from_slice(&key.to_le_bytes());
    e.extend_from_slice(&[8, 0, 0, 0x10]);
    e.extend_from_slice(&value.to_le_bytes());
    e
}

fn words32(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn words16(v: &[u16]) -> Vec<u8> {
    v.iter().flat_map(|w| w.to_le_bytes()).collect()
}

#[test]
fn headers_read_their_fields() {
    let d: Vec<u8> = (1..=20).collect();
    let t = TypeHeader::parse(&d, 0).unwrap();
    assert_eq!(
        (t.header_size(), t.size(), t.id(), t.flags(), t.reserved()),
        (0x0403, 0x0807_0605, 9, 10, 0x0c0b)
    );
    assert_eq!(
        (t.entry_count(), t.entries_start()),
        (0x100f_0e0d, 0x1413_1211)
    );
    let s = TypeSpecHeader::parse(&d, 0).unwrap();
    assert_eq!(
        (
            s.header_size(),
            s.size(),
            s.id(),
            s.res0(),
            s.types_count(),
            s.entry_count()
        ),
        (0x0403, 0x0807_0605, 9, 10, 0x0c0b, 0x100f_0e0d)
    );
}

#[test]
fn wide_offsets() {
    let mut entries = simple(0, 0, 7);
    entries.extend(simple(1, 2, 9));
    let d = type_chunk(3, 0, 3, &words32(&[0, NO_ENTRY, 16]), &entries);
    let t = TypeChunk::parse(&d, 0, d.len()).unwrap();
    assert_eq!((t.id(), t.is_sparse(), t.is_offset16()), (3, false, false));
    assert_eq!(t.config().config().density(), 240);
    assert_eq!(t.entry_offset(0), Some(0));
    assert_eq!(t.entry_offset(1), None);
    assert_eq!(t.entry_offset(2), Some(16));
    assert_eq!(t.entry_offset(3), None);
    let e = t.entry(2).unwrap().unwrap();
    assert_eq!((e.key(), e.is_public(), e.index()), (1, true, 2));
    assert_eq!(e.value().unwrap().value(), Value::Int(9));
    let all: Vec<_> = t.entries().map(|(i, e)| (i, e.unwrap().key())).collect();
    assert_eq!(all, [(0, 0), (2, 1)]);
}

#[test]
fn short_offsets() {
    let mut entries = simple(5, 0, 1);
    entries.extend(simple(6, 0, 2));
    // Units of 4 bytes, 0xffff for none.
    let d = type_chunk(1, FLAG_OFFSET16, 3, &words16(&[4, 0xffff, 0, 0]), &entries);
    let t = TypeChunk::parse(&d, 0, d.len()).unwrap();
    assert!(t.is_offset16());
    assert_eq!(t.entry_offset(0), Some(16));
    assert_eq!(t.entry_offset(1), None);
    assert_eq!(t.entry_offset(2), Some(0));
    assert_eq!(t.entry(0).unwrap().unwrap().key(), 6);
    assert_eq!(t.entries().count(), 2);
}

#[test]
fn sparse_offsets() {
    let mut entries = simple(10, 0, 1);
    entries.extend(simple(11, 0, 2));
    entries.extend(simple(12, 0, 3));
    // (index, offset / 4) pairs sorted by index.
    let pairs = words16(&[2, 0, 7, 4, 100, 8]);
    let d = type_chunk(1, FLAG_SPARSE, 3, &pairs, &entries);
    let t = TypeChunk::parse(&d, 0, d.len()).unwrap();
    assert!(t.is_sparse());
    assert_eq!(t.entry_offset(2), Some(0));
    assert_eq!(t.entry_offset(7), Some(16));
    assert_eq!(t.entry_offset(100), Some(32));
    for absent in [0, 1, 3, 8, 99, 101, 0xffff] {
        assert_eq!(t.entry_offset(absent), None, "{absent}");
    }
    let all: Vec<_> = t.entries().map(|(i, e)| (i, e.unwrap().key())).collect();
    assert_eq!(all, [(2, 10), (7, 11), (100, 12)]);
}

#[test]
fn unreadable_entries_are_errors_of_their_own() {
    // The second offset is unaligned; the first entry still reads.
    let entries = simple(0, 0, 7);
    let d = type_chunk(1, 0, 2, &words32(&[0, 2]), &entries);
    let t = TypeChunk::parse(&d, 0, d.len()).unwrap();
    let all: Vec<_> = t.entries().map(|(i, e)| (i, e.is_ok())).collect();
    assert_eq!(all, [(0, true), (1, false)]);
}

#[test]
fn spec_flags() {
    let mut d = Vec::new();
    d.extend_from_slice(&0x0202_u16.to_le_bytes());
    d.extend_from_slice(&16_u16.to_le_bytes());
    d.extend_from_slice(&24_u32.to_le_bytes());
    d.extend_from_slice(&[4, 0, 0, 0]);
    d.extend_from_slice(&3_u32.to_le_bytes());
    d.extend_from_slice(&words32(&[SPEC_PUBLIC, SPEC_STAGED_API | 0x100]));
    let s = TypeSpec::parse(&d, 0, d.len()).unwrap();
    assert_eq!((s.id(), s.offset()), (4, 0));
    assert_eq!(s.flags(0), Some(SPEC_PUBLIC));
    assert_eq!(s.flags(1), Some(SPEC_STAGED_API | 0x100));
    // The third flag would run past the chunk.
    assert_eq!(s.flags(2), None);
    assert_eq!(s.flags(3), None);
}
