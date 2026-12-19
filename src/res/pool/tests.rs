use super::*;

/// Encodes `s` as a UTF-8 pool string: UTF-16 length, UTF-8 length, bytes,
/// NUL.
fn utf8_entry(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let put = |out: &mut Vec<u8>, n: usize| {
        if n > 0x7f {
            out.push(0x80 | (n >> 8) as u8);
            out.push(n as u8);
        } else {
            out.push(n as u8);
        }
    };
    put(&mut out, s.encode_utf16().count());
    put(&mut out, s.len());
    out.extend_from_slice(s.as_bytes());
    out.push(0);
    out
}

/// Encodes `units` as a UTF-16 pool string: length, units, NUL.
fn utf16_entry(units: &[u16]) -> Vec<u8> {
    let mut out = Vec::new();
    if units.len() > 0x7fff {
        out.extend_from_slice(&(0x8000 | (units.len() >> 16) as u16).to_le_bytes());
        out.extend_from_slice(&(units.len() as u16).to_le_bytes());
    } else {
        out.extend_from_slice(&(units.len() as u16).to_le_bytes());
    }
    for u in units {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out.extend_from_slice(&[0, 0]);
    out
}

/// A pool chunk built from encoded strings and styles (spans of name,
/// first, last).
fn chunk(utf8: bool, entries: &[Vec<u8>], styles: &[&[(u32, u32, u32)]]) -> Vec<u8> {
    let count = entries.len();
    let header = 28 + 4 * (count + styles.len());
    let mut strings = Vec::new();
    let mut offsets = Vec::new();
    for e in entries {
        offsets.push(strings.len() as u32);
        strings.extend_from_slice(e);
    }
    while strings.len() % 4 != 0 {
        strings.push(0);
    }
    let mut style_data = Vec::new();
    let mut style_offsets = Vec::new();
    for spans in styles {
        style_offsets.push(style_data.len() as u32);
        for &(n, a, b) in *spans {
            for v in [n, a, b] {
                style_data.extend_from_slice(&v.to_le_bytes());
            }
        }
        style_data.extend_from_slice(&SPAN_END.to_le_bytes());
    }
    if !styles.is_empty() {
        style_data.extend_from_slice(&[0xff; 8]);
    }
    let strings_start = header;
    let styles_start = if styles.is_empty() {
        0
    } else {
        header + strings.len()
    };
    let size = header + strings.len() + style_data.len();
    let mut d = Vec::new();
    d.extend_from_slice(&1_u16.to_le_bytes());
    d.extend_from_slice(&28_u16.to_le_bytes());
    d.extend_from_slice(&(size as u32).to_le_bytes());
    d.extend_from_slice(&(count as u32).to_le_bytes());
    d.extend_from_slice(&(styles.len() as u32).to_le_bytes());
    d.extend_from_slice(&(if utf8 { UTF8_FLAG } else { 0 }).to_le_bytes());
    d.extend_from_slice(&(strings_start as u32).to_le_bytes());
    d.extend_from_slice(&(styles_start as u32).to_le_bytes());
    for o in offsets.iter().chain(style_offsets.iter()) {
        d.extend_from_slice(&o.to_le_bytes());
    }
    d.extend_from_slice(&strings);
    d.extend_from_slice(&style_data);
    d
}

fn put32(d: &mut [u8], at: usize, v: u32) {
    d[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn read(d: &[u8]) -> (StringPool<'_>, Notes) {
    let mut notes = Notes::new(&Limits::NONE);
    let p = StringPool::parse(d, 0, d.len(), &Limits::NONE, &mut notes).unwrap();
    (p, notes)
}

#[test]
fn header_fields_read_at_their_offsets() {
    let mut d = vec![0_u8; 28];
    d[0..2].copy_from_slice(&1_u16.to_le_bytes());
    d[2..4].copy_from_slice(&28_u16.to_le_bytes());
    put32(&mut d, 4, 0x1111);
    put32(&mut d, 8, 0x2222);
    put32(&mut d, 12, 0x3333);
    put32(&mut d, 16, 0x0101);
    put32(&mut d, 20, 0x5555);
    put32(&mut d, 24, 0x6666);
    let h = PoolHeader::parse(&d, 0).unwrap();
    assert_eq!((h.chunk_type(), h.header_size(), h.size()), (1, 28, 0x1111));
    assert_eq!(
        (h.string_count(), h.style_count(), h.flags()),
        (0x2222, 0x3333, 0x0101)
    );
    assert_eq!((h.strings_start(), h.styles_start()), (0x5555, 0x6666));
    let s = [1_u8, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0];
    let span = Span::parse(&s, 0).unwrap();
    assert_eq!(
        (span.name(), span.first_char(), span.last_char()),
        (1, 2, 3)
    );
}

#[test]
fn utf8_strings() {
    let d = chunk(
        true,
        &[utf8_entry("abc"), utf8_entry(""), utf8_entry("é😀")],
        &[],
    );
    let (p, notes) = read(&d);
    assert!(notes.is_empty());
    assert_eq!(p.faults().count(), 0);
    assert_eq!(
        (p.len(), p.declared_len(), p.is_utf8(), p.is_sorted()),
        (3, 3, true, false)
    );
    let s = p.get(0).unwrap();
    assert_eq!(
        (s.as_str(), s.len_units(), s.index(), s.raw()),
        (Some("abc"), 3, 0, &b"abc"[..])
    );
    assert_eq!(s.offset(), 28 + 12 + 2);
    assert!(p.get(1).unwrap().is_empty());
    let e = p.get(2).unwrap();
    assert_eq!(e.len_units(), 3);
    assert_eq!(e.units().collect::<Vec<_>>(), [0xe9, 0xd83d, 0xde00]);
    assert!(e.eq_str("é😀") && e.is_well_formed());
    assert_eq!(e.to_string(), "é😀");
    assert_eq!(
        p.get(3),
        Err(Error::BadIndex {
            what: "string pool index",
            index: 3,
            count: 3
        })
    );
}

#[test]
fn utf16_strings() {
    let lone = [0x61, 0xd800, 0x62];
    let d = chunk(
        false,
        &[utf16_entry(&[0x68, 0x69]), utf16_entry(&lone)],
        &[],
    );
    let (p, _) = read(&d);
    assert_eq!(p.faults().count(), 0);
    let s = p.get(0).unwrap();
    assert!(s.eq_str("hi") && s.as_str().is_none() && s.is_well_formed());
    let l = p.get(1).unwrap();
    assert!(!l.is_well_formed());
    assert_eq!(l.to_string(), "a\u{fffd}b");
    assert_eq!(l.units().collect::<Vec<_>>(), lone);
}

#[test]
fn long_utf16_length_takes_two_units() {
    let units = vec![0x41_u16; 0x8001];
    let d = chunk(false, &[utf16_entry(&units)], &[]);
    let (p, _) = read(&d);
    let s = p.get(0).unwrap();
    assert_eq!(s.len_units(), 0x8001);
    assert_eq!(s.offset(), 28 + 4 + 4);
}

#[test]
fn utf8_decoding_as_android() {
    // A stray continuation byte is a unit of its own; a three-byte surrogate
    // stays a lone surrogate; a lead byte from 0xf8 decodes three bits.
    let cases: [(&[u8], &[u16]); 5] = [
        (&[0x80], &[0x80]),
        (&[0xc3, 0xa9], &[0xe9]),
        (&[0xed, 0xa0, 0x80], &[0xd800]),
        (&[0xf0, 0x9f, 0x98, 0x80], &[0xd83d, 0xde00]),
        (&[0xf8, 0x80, 0x80, 0x81], &[0x0001]),
    ];
    for (bytes, units) in cases {
        assert_eq!(utf16_length(bytes), Some(units.len() as u64), "{bytes:x?}");
        let s = PoolStr {
            bytes: Blob(bytes),
            utf8: true,
            offset: 0,
            index: 0,
            units: units.len() as u32,
            recovered: false,
        };
        assert_eq!(s.units().collect::<Vec<_>>(), units, "{bytes:x?}");
    }
    assert_eq!(utf16_length(&[0x61, 0xe2, 0x82]), None);
    assert_eq!(utf16_length(&[0xf0, 0x9f]), None);
    assert_eq!(utf16_length(&[]), Some(0));
}

#[test]
fn string_faults() {
    // Offsets: entry 0 good, entry 1 past the data.
    let mut d = chunk(true, &[utf8_entry("abcd"), utf8_entry("x")], &[]);
    put32(&mut d, 32, 0x100);
    let (p, _) = read(&d);
    assert_eq!(p.lookup(1), Err(StringFault::OffsetOutside));
    assert_eq!(p.lookup(9), Err(StringFault::IndexOutOfRange));
    // UTF-8 length longer than the data.
    let mut d = chunk(true, &[utf8_entry("abcd"), utf8_entry("x")], &[]);
    d[28 + 8 + 1] = 0x40;
    assert_eq!(read(&d).0.lookup(0), Err(StringFault::LengthOverrun));
    // Declared UTF-16 length that differs from the decoded one.
    let mut d = chunk(true, &[utf8_entry("abcd")], &[]);
    d[28 + 4] = 3;
    assert_eq!(read(&d).0.lookup(0), Err(StringFault::LengthDiffers));
    // A sequence that runs past the string's end.
    let mut d = chunk(true, &[utf8_entry("abcd")], &[]);
    d[28 + 4 + 2 + 3] = 0xe2;
    assert_eq!(read(&d).0.lookup(0), Err(StringFault::Utf8Overrun));
    // UTF-16 without its NUL, and with a length past the data.
    let mut d = chunk(false, &[utf16_entry(&[0x61]), utf16_entry(&[0x62])], &[]);
    d[28 + 8 + 4] = 0x63;
    assert_eq!(read(&d).0.lookup(0), Err(StringFault::Unterminated));
    let mut d = chunk(false, &[utf16_entry(&[0x61]), utf16_entry(&[0x62])], &[]);
    d[28 + 8] = 9;
    assert_eq!(read(&d).0.lookup(0), Err(StringFault::LengthOverrun));
    assert!(matches!(
        read(&d).0.get(0),
        Err(Error::Malformed { offset: 28, .. })
    ));
}

#[test]
fn utf8_length_recovered_past_15_bits() {
    // A UTF-8 length of 0x8003 stored as 3: the NUL is searched at 3,
    // then at 0x8003, where it is; a NUL at 10 is not looked at.
    let mut text = "a".repeat(0x8003).into_bytes();
    text[10] = 0;
    let mut e = vec![0x80, 0x03, 0x03];
    e.extend_from_slice(&text);
    e.push(0);
    let d = chunk(true, &[e], &[]);
    let (p, _) = read(&d);
    let s = p.get(0).unwrap();
    assert!(s.length_recovered());
    assert_eq!((s.raw().len(), s.len_units()), (0x8003, 0x8003));
    // The search stops at the caller's limit.
    let mut notes = Notes::new(&Limits::NONE);
    let small = Limits::NONE.with_string_bytes(0x100);
    let p = StringPool::parse(&d, 0, d.len(), &small, &mut notes).unwrap();
    assert_eq!(p.lookup(0), Err(StringFault::LimitExceeded));
    assert!(matches!(
        p.get(0),
        Err(Error::LimitExceeded {
            what: "string_bytes",
            ..
        })
    ));
}

#[test]
fn styles_and_spans() {
    let d = chunk(
        true,
        &[utf8_entry("bold"), utf8_entry("b")],
        &[&[(1, 0, 3), (1, 1, 1)]],
    );
    let (p, _) = read(&d);
    assert_eq!(p.faults().count(), 0);
    assert_eq!(p.declared_styles(), 1);
    let spans: Vec<_> = p.style(0).unwrap().map(|s| s.unwrap()).collect();
    assert_eq!(spans.len(), 2);
    assert_eq!(
        (spans[0].name(), spans[0].first_char(), spans[0].last_char()),
        (1, 0, 3)
    );
    assert!(p.style(1).is_none());
    // A style that runs off the data ends with one error.
    let cut = &d[..d.len() - 24];
    let mut notes = Notes::new(&Limits::NONE);
    let p = StringPool::parse(cut, 0, d.len(), &Limits::NONE, &mut notes).unwrap();
    let mut spans = p.style(0).unwrap();
    assert!(spans.next().unwrap().is_ok());
    assert!(spans.next().unwrap().is_err());
    assert!(spans.next().is_none());
}

#[test]
fn faults_by_release() {
    // The last UTF-16 unit is not NUL: refused from Android 7 (API 24).
    let mut d = chunk(false, &[utf16_entry(&[0x61])], &[]);
    let n = d.len();
    d[n - 2] = 1;
    let (p, _) = read(&d);
    assert_eq!(
        p.faults().collect::<Vec<_>>(),
        [PoolFault::LastUtf16Unterminated]
    );
    assert_eq!(p.refusal(Platform::api(23)), None);
    assert_eq!(
        p.refusal(Platform::api(24)),
        Some(PoolFault::LastUtf16Unterminated)
    );
    // The same for UTF-8: every release.
    let mut d = chunk(true, &[utf8_entry("abc")], &[]);
    let n = d.len();
    d[n - 1] = 1;
    assert_eq!(
        read(&d).0.refusal(Platform::api(21)),
        Some(PoolFault::LastUtf8Unterminated)
    );
    // A header size that is not a multiple of four: from Android 9.
    let mut d = chunk(true, &[utf8_entry("abc")], &[]);
    d[2] = 30;
    let (p, _) = read(&d);
    assert_eq!(p.faults().collect::<Vec<_>>(), [PoolFault::ChunkCheck]);
    assert_eq!(p.refusal(Platform::api(27)), None);
    assert_eq!(p.refusal(Platform::api(28)), Some(PoolFault::ChunkCheck));
    // Fewer bytes than the header: from Android 9.
    let d = chunk(true, &[], &[]);
    let mut notes = Notes::new(&Limits::NONE);
    let p = StringPool::parse(&d, 0, 20, &Limits::NONE, &mut notes).unwrap();
    assert!(p.faults().any(|f| f == PoolFault::SmallerThanHeader));
    assert!(
        p.faults()
            .all(|f| f.since() == 28 || f == PoolFault::HeaderOutside)
    );
    // Styles that start before the strings: every release.
    let mut d = chunk(true, &[utf8_entry("a")], &[&[(0, 0, 0)]]);
    put32(&mut d, 24, 8);
    assert!(
        read(&d)
            .0
            .faults()
            .any(|f| f == PoolFault::StylesBeforeStrings)
    );
    // Style offsets that run into the string data: Android 17 only.
    let mut d = chunk(true, &[utf8_entry("a")], &[&[(0, 0, 0)]]);
    put32(&mut d, 20, 28 + 4);
    put32(&mut d, 32, 4);
    let (p, _) = read(&d);
    assert!(p.faults().any(|f| f == PoolFault::StyleEntriesPastStrings));
    assert_eq!(p.refusal(Platform::api(36)), None);
    assert_eq!(
        p.refusal(Platform::api(37)),
        Some(PoolFault::StyleEntriesPastStrings)
    );
    // No string data while strings are declared.
    let mut d = chunk(true, &[utf8_entry("a")], &[]);
    let size = d.len() as u32;
    put32(&mut d, 20, size - 2);
    assert!(read(&d).0.faults().any(|f| f == PoolFault::StringsPastEnd));
    let mut d = chunk(true, &[utf8_entry("a")], &[&[(0, 0, 0)]]);
    let start = u32::from_le_bytes(d[20..24].try_into().unwrap());
    put32(&mut d, 24, start);
    assert!(
        read(&d)
            .0
            .faults()
            .any(|f| f == PoolFault::StylesBeforeStrings)
    );
}

#[test]
fn counts_clamped_with_notes() {
    let mut d = chunk(true, &[utf8_entry("a")], &[]);
    put32(&mut d, 8, 1000);
    put32(&mut d, 16, UTF8_FLAG | 0x4);
    let (p, notes) = read(&d);
    assert!(p.faults().any(|f| f == PoolFault::EntriesPastEnd));
    assert_eq!(p.declared_len(), 1000);
    assert!(p.len() < 1000);
    assert!(notes.contains(NoteKind::StringCountClamped));
    assert!(notes.contains(NoteKind::PoolFlagsUnknown));
    assert_eq!(p.get(0).unwrap().as_str(), Some("a"));
    let mut d = chunk(true, &[utf8_entry("a")], &[&[(0, 0, 0)]]);
    put32(&mut d, 12, 1 << 30);
    let (p, notes) = read(&d);
    assert!(notes.contains(NoteKind::StyleCountClamped));
    assert!(p.faults().any(|f| f == PoolFault::StyleCountOverflow));
}

#[test]
fn header_must_lie_in_the_data() {
    let mut notes = Notes::new(&Limits::NONE);
    assert!(matches!(
        StringPool::parse(&[1, 0, 28, 0], 0, 4, &Limits::NONE, &mut notes),
        Err(Error::Truncated { .. })
    ));
    let e = StringPool::empty();
    assert!(e.is_empty() && e.header().is_err() && e.lookup(0).is_err());
}

/// **A written pool reads back as written, in either encoding.** Lengths
/// past one unit (0x7f bytes in UTF-8, 0x7fff units in UTF-16) take two;
/// UTF-8 holds a character past the Basic Multilingual Plane as its two
/// surrogates (U+1F600 is `ED A0 BD ED B8 80`), counted as two UTF-16 units.
#[test]
fn a_written_pool_reads_back() {
    let wide = "y".repeat(0x8000);
    let long = "x".repeat(200);
    for (encoding, strings) in [
        (
            Encoding::Utf16,
            vec!["", "a", long.as_str(), wide.as_str(), "é", "\u{1f600}"],
        ),
        (
            Encoding::Utf8,
            vec!["", "a", long.as_str(), "é", "\u{1f600}"],
        ),
    ] {
        let mut out = Vec::new();
        StringPool::write(&strings, &[], encoding, &mut out).unwrap();
        assert_eq!(out.len() % 4, 0);
        let mut notes = Notes::new(&Limits::NONE);
        let pool = StringPool::parse(&out, 0, out.len(), &Limits::NONE, &mut notes).unwrap();
        assert_eq!(pool.is_utf8(), encoding == Encoding::Utf8);
        assert_eq!(pool.len(), strings.len() as u32);
        for (i, s) in strings.iter().enumerate() {
            let read = pool.lookup(i as u32).unwrap();
            assert_eq!(
                read.len_units(),
                s.encode_utf16().count() as u32,
                "{encoding:?} {i}"
            );
            if encoding == Encoding::Utf16 || !s.contains('\u{1f600}') {
                assert!(read.eq_str(s), "{encoding:?} {i}");
            }
        }
        if encoding == Encoding::Utf8 {
            let emoji = pool.lookup(4).unwrap();
            assert_eq!(emoji.raw(), [0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80]);
        }
    }
}

/// **A string its encoding cannot state is refused.** UTF-8 states at most
/// 0x7fff units.
#[test]
fn a_string_too_long_for_its_encoding_is_refused() {
    let wide = "y".repeat(0x8000);
    let mut out = Vec::new();
    assert!(matches!(
        StringPool::write(&[wide.as_str()], &[], Encoding::Utf8, &mut out),
        Err(Error::LimitExceeded { .. })
    ));
}

/// **A written pool's styles read back.** The styled strings come first;
/// each style lists its spans, a tag naming a pool string.
#[test]
fn a_written_pools_styles_read_back() {
    let span = |name, first_char, last_char| StyleSpan {
        name,
        first_char,
        last_char,
    };
    let mut out = Vec::new();
    StringPool::write(
        &["bold and italic", "plain", "b", "i"],
        &[vec![span(2, 0, 3), span(3, 9, 14)], vec![]],
        Encoding::Utf8,
        &mut out,
    )
    .unwrap();
    assert_eq!(out.len() % 4, 0);
    let mut notes = Notes::new(&Limits::NONE);
    let pool = StringPool::parse(&out, 0, out.len(), &Limits::NONE, &mut notes).unwrap();
    assert_eq!(pool.len(), 4);
    let spans = |i| -> Vec<(u32, u32, u32)> {
        pool.style(i)
            .unwrap()
            .map(|s| s.unwrap())
            .map(|s| (s.name(), s.first_char(), s.last_char()))
            .collect()
    };
    assert_eq!(spans(0), [(2, 0, 3), (3, 9, 14)]);
    assert_eq!(spans(1), []);
    assert!(pool.style(2).is_none());
    assert!(pool.lookup(2).unwrap().eq_str("b"));
    assert!(matches!(
        StringPool::write(&["a"], &[vec![], vec![]], Encoding::Utf8, &mut Vec::new()),
        Err(Error::LimitExceeded { .. })
    ));
}
