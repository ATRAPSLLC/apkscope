use ruzstd::encoding::{CompressionLevel, compress_to_vec};

use super::*;

/// Builds a format 2 or 3 store: `width`-byte index entries (two per
/// assembly, sorted by hash), then the descriptors, names and images.
fn store(version: u32, width: u32, assemblies: &[(&str, &[u8])]) -> Vec<u8> {
    let n = assemblies.len() as u32;
    let names: Vec<u8> = assemblies
        .iter()
        .flat_map(|(name, _)| {
            let mut v = (name.len() as u32).to_le_bytes().to_vec();
            v.extend_from_slice(name.as_bytes());
            v
        })
        .collect();
    let data_start = 20 + 2 * n * width + 28 * n + names.len() as u32;
    let mut out = Vec::new();
    for v in [MAGIC, version, n, 2 * n, 2 * n * width] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    let mut index: Vec<(u64, u32)> = (0..n)
        .flat_map(|i| [(u64::from(i) * 2 + 7, i), (u64::from(i) * 2 + 8, i)])
        .collect();
    index.sort();
    for (hash, i) in index {
        if width >= 12 {
            out.extend_from_slice(&hash.to_le_bytes());
        } else {
            out.extend_from_slice(&(hash as u32).to_le_bytes());
        }
        out.extend_from_slice(&i.to_le_bytes());
        if width % 4 == 1 {
            out.push(u8::from(i == 1));
        }
    }
    let mut offset = data_start;
    for (i, (_, image)) in assemblies.iter().enumerate() {
        let size = image.len() as u32;
        // Mapping indices reversed; the second assembly has config data
        // (its last byte), the first debug data (its first byte).
        let (debug, config) = match i {
            0 => ((offset, 1), (0, 0)),
            1 => ((0, 0), (offset + size - 1, 1)),
            _ => ((0, 0), (0, 0)),
        };
        for v in [
            n - 1 - i as u32,
            offset,
            size,
            debug.0,
            debug.1,
            config.0,
            config.1,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        offset += size;
    }
    out.extend_from_slice(&names);
    for (_, image) in assemblies {
        out.extend_from_slice(image);
    }
    out
}

fn compressed(magic: u32, index: u32, plain: &[u8], body: &[u8]) -> Vec<u8> {
    let mut v = magic.to_le_bytes().to_vec();
    v.extend_from_slice(&index.to_le_bytes());
    v.extend_from_slice(&(plain.len() as u32).to_le_bytes());
    v.extend_from_slice(body);
    v
}

fn read_all(s: &AssemblyStore<'_>) -> Vec<(Option<Vec<u8>>, Vec<u8>)> {
    s.assemblies()
        .map(|a| {
            let a = a.unwrap();
            let mut scratch = Vec::new();
            let data = s.read(&a, &mut scratch, &Limits::NONE).unwrap().to_vec();
            (a.name.map(<[u8]>::to_vec), data)
        })
        .collect()
}

#[test]
fn header_and_descriptor_fields_are_distinct() {
    let mut b = Vec::new();
    for v in [MAGIC, 0x8001_0003, 3, 6, 54] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    let h = StoreHeader::parse(&b, 0).unwrap();
    assert_eq!(
        (
            h.magic(),
            h.version(),
            h.entry_count(),
            h.index_entry_count(),
            h.index_size()
        ),
        (MAGIC, 0x8001_0003, 3, 6, 54)
    );
    let b: Vec<u8> = (1..=7_u32).flat_map(u32::to_le_bytes).collect();
    let d = EntryDescriptor::parse(&b, 0).unwrap();
    assert_eq!(
        (d.mapping_index(), d.data(), d.debug(), d.config()),
        (1, Span::new(2, 3), Span::new(4, 5), Span::new(6, 7))
    );
    let d = EntryDescriptorV1::parse(&b, 0).unwrap();
    assert_eq!(
        (d.data(), d.debug(), d.config()),
        (Span::new(1, 2), Span::new(3, 4), Span::new(5, 6))
    );
    let mut b = 0x1122_3344_5566_7788_u64.to_le_bytes().to_vec();
    for v in [9_u32, 10, 11] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    let g = GlobalIndexEntry::parse(&b, 0).unwrap();
    assert_eq!(
        (
            g.name_hash(),
            g.mapping_index(),
            g.local_index(),
            g.store_id()
        ),
        (0x1122_3344_5566_7788, 9, 10, 11)
    );
}

#[test]
fn every_index_width() {
    let assemblies: &[(&str, &[u8])] =
        &[("A.dll", b"MZ-a"), ("Bee.dll", b"MZ-bee"), ("C.dll", b"MZ")];
    for (version, width, ignore) in [
        (0x8001_0002, 12, None),
        (0x0002_0002, 8, None),
        (0x8003_0002, 13, Some(())),
        (0x0004_0003, 9, Some(())),
    ] {
        let data = store(version, width, assemblies);
        let s = AssemblyStore::parse(&data).unwrap();
        assert_eq!(s.format(), version & 0xffff);
        assert_eq!(s.is_64bit(), version & FLAG_64BIT != 0);
        let index = s.index();
        assert_eq!(
            (index.len(), index.declared_len(), index.byte_len()),
            (6, 6, 6 * width as usize)
        );
        let entries: Vec<_> = index.iter().collect();
        assert_eq!(
            entries.iter().map(|e| e.name_hash).collect::<Vec<_>>(),
            [7, 8, 9, 10, 11, 12]
        );
        assert_eq!(
            entries
                .iter()
                .map(|e| e.descriptor_index)
                .collect::<Vec<_>>(),
            [0, 0, 1, 1, 2, 2]
        );
        assert_eq!(entries[2].ignore, ignore.map(|()| true));
        assert_eq!(entries[0].ignore, ignore.map(|()| false));
        assert_eq!(index.iter().next_back(), index.get(5));
        let all: Vec<_> = s.assemblies().map(Result::unwrap).collect();
        assert_eq!(
            all.iter().map(|a| a.mapping_index).collect::<Vec<_>>(),
            [Some(2), Some(1), Some(0)]
        );
        assert_eq!(s.span(all[0].debug.unwrap(), "t").unwrap(), b"M");
        assert_eq!(s.span(all[1].config.unwrap(), "t").unwrap(), b"e");
        assert_eq!(
            (all[0].config, all[1].debug, all[2].debug),
            (None, None, None)
        );
        assert_eq!(
            read_all(&s),
            [
                (Some(b"A.dll".to_vec()), b"MZ-a".to_vec()),
                (Some(b"Bee.dll".to_vec()), b"MZ-bee".to_vec()),
                (Some(b"C.dll".to_vec()), b"MZ".to_vec())
            ]
        );
    }
    let s = store(0x8001_0003, 13, assemblies);
    assert_eq!(
        AssemblyStore::parse(&s).unwrap().abi(),
        Some(StoreAbi::Arm64)
    );
    assert_eq!(StoreAbi::of(0x0004_0000).map(StoreAbi::name), Some("x86"));
}

#[test]
fn compressed_images() {
    let plain: Vec<u8> = (0..5000_u32).map(|i| (i % 251) as u8).collect();
    let lz4 = compressed(LZ4_MAGIC, 4, &plain, &lz4_flex::block::compress(&plain));
    let zstd = compressed(
        ZSTD_MAGIC,
        5,
        &plain,
        &compress_to_vec(&plain[..], CompressionLevel::Fastest),
    );
    let data = store(0x8001_0003, 9, &[("L.dll", &lz4), ("Z.dll", &zstd)]);
    let s = AssemblyStore::parse(&data).unwrap();
    let all: Vec<_> = s.assemblies().map(Result::unwrap).collect();
    assert_eq!(
        s.compression(&all[0]).unwrap(),
        Some(Compressed {
            kind: Compression::Lz4,
            descriptor_index: 4,
            uncompressed_size: 5000
        })
    );
    assert_eq!(
        s.compression(&all[1]).unwrap(),
        Some(Compressed {
            kind: Compression::Zstd,
            descriptor_index: 5,
            uncompressed_size: 5000
        })
    );
    for a in &all {
        let mut scratch = Vec::new();
        let d = s.read(a, &mut scratch, &Limits::NONE).unwrap();
        assert!(matches!(d, AssemblyData::Decompressed(_)));
        assert_eq!(&*d, &plain[..]);
        // Above the limit.
        let mut scratch = Vec::new();
        assert!(matches!(
            s.read(a, &mut scratch, &Limits::NONE.with_inflate_bytes(4999)),
            Err(Error::LimitExceeded { .. })
        ));
    }
    // A stated size that the data does not decompress to, either way.
    for (magic, body) in [
        (LZ4_MAGIC, lz4_flex::block::compress(&plain)),
        (
            ZSTD_MAGIC,
            compress_to_vec(&plain[..], CompressionLevel::Fastest),
        ),
    ] {
        for len in [4999, 5001] {
            let mut img = compressed(magic, 0, &plain[..1], &body);
            img[8..12].copy_from_slice(&(len as u32).to_le_bytes());
            let data = store(0x8001_0003, 9, &[("X.dll", &img)]);
            let s = AssemblyStore::parse(&data).unwrap();
            let a = s.assemblies().next().unwrap().unwrap();
            let mut scratch = Vec::new();
            assert!(
                matches!(
                    s.read(&a, &mut scratch, &Limits::NONE),
                    Err(Error::Decompress { .. })
                ),
                "{magic:x} {len}"
            );
        }
    }
    // A Zstandard frame with a bad checksum.
    let mut body = compress_to_vec(&plain[..], CompressionLevel::Fastest);
    assert!(body[4] & 0x04 != 0, "the encoder writes a checksum");
    {
        let last = body.len() - 1;
        body[last] ^= 1;
        let img = compressed(ZSTD_MAGIC, 0, &plain, &body);
        let data = store(0x8001_0003, 9, &[("X.dll", &img)]);
        let s = AssemblyStore::parse(&data).unwrap();
        let a = s.assemblies().next().unwrap().unwrap();
        let mut scratch = Vec::new();
        assert!(s.read(&a, &mut scratch, &Limits::NONE).is_err());
    }
    // A header cut short (4 and 11 bytes), and a size of zero: the runtime
    // aborts on each, the first as an incomplete header.
    let short = |len: usize| {
        let mut img = compressed(ZSTD_MAGIC, 0, &plain, b"");
        img.truncate(len);
        img
    };
    for (img, truncated) in [
        (short(4), true),
        (short(11), true),
        (compressed(LZ4_MAGIC, 0, b"", b"x"), false),
    ] {
        let data = store(0x8001_0003, 9, &[("X.dll", &img)]);
        let s = AssemblyStore::parse(&data).unwrap();
        let a = s.assemblies().next().unwrap().unwrap();
        let e = s.compression(&a).unwrap_err();
        assert_eq!(matches!(e, Error::Truncated { .. }), truncated, "{e:?}");
        assert_eq!(matches!(e, Error::Malformed { .. }), !truncated, "{e:?}");
    }
}

#[test]
fn a_store_in_an_elf_library() {
    let data = store(0x8001_0003, 9, &[("A.dll", b"MZ-a")]);
    for (symbol, section) in [
        (
            Some(("_assembly_store", 0x1000, data.len() as u64, 4)),
            ".rodata",
        ),
        (None, "payload"),
    ] {
        let lib = elf(true, section, &data, symbol);
        let s = AssemblyStore::parse(&lib).unwrap();
        assert_eq!(&lib[s.base()..s.base() + data.len()], &data[..]);
        assert_eq!(read_all(&s), [(Some(b"A.dll".to_vec()), b"MZ-a".to_vec())]);
    }
}

/// Builds a format 1 store with `images`, and the global index if `id` is 0.
fn store_v1(id: u32, images: &[&[u8]], global: &[(u64, u32, u32, u32)]) -> Vec<u8> {
    let n = images.len() as u32;
    let g = global.len() as u32;
    let mut out = Vec::new();
    for v in [MAGIC, 1, n, g, id] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    let mut offset = 20 + 24 * n + if id == 0 { 40 * g } else { 0 };
    for image in images {
        for v in [offset, image.len() as u32, 0, 0, 0, 0] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        offset += image.len() as u32;
    }
    if id == 0 {
        for shift in [0, 32] {
            for &(hash, mapping, local, store) in global {
                out.extend_from_slice(&(hash << shift).to_le_bytes());
                for v in [mapping, local, store] {
                    out.extend_from_slice(&v.to_le_bytes());
                }
            }
        }
    }
    for image in images {
        out.extend_from_slice(image);
    }
    out
}

#[test]
fn format_1_stores_and_manifest() {
    let global = [(0x11, 0, 0, 0), (0x22, 1, 0, 1)];
    let index = store_v1(0, &[b"MZ-a"], &global);
    let arch = store_v1(1, &[b"MZ-bee"], &[]);
    let s = AssemblyStore::parse(&index).unwrap();
    assert_eq!(
        (
            s.format(),
            s.store_id(),
            s.index().len(),
            s.descriptors().len()
        ),
        (1, Some(0), 0, 0)
    );
    let (g32, g64) = s.global_index();
    assert_eq!(
        g32.iter()
            .map(|e| (
                e.name_hash(),
                e.mapping_index(),
                e.local_index(),
                e.store_id()
            ))
            .collect::<Vec<_>>(),
        [(0x11, 0, 0, 0), (0x22, 1, 0, 1)]
    );
    assert_eq!(
        g64.iter().map(|e| e.name_hash()).collect::<Vec<_>>(),
        [0x11 << 32, 0x22 << 32]
    );
    assert_eq!(read_all(&s), [(None, b"MZ-a".to_vec())]);
    let s = AssemblyStore::parse(&arch).unwrap();
    assert_eq!((s.store_id(), s.global_index().0.len()), (Some(1), 0));
    assert_eq!(read_all(&s), [(None, b"MZ-bee".to_vec())]);
    // A version above 1 with the format bits of 1.
    let mut v = index.clone();
    v[4..8].copy_from_slice(&0x8001_0001_u32.to_le_bytes());
    assert!(matches!(
        AssemblyStore::parse(&v),
        Err(Error::Unsupported { .. })
    ));

    let manifest = b"Hash 32     Hash 64             Blob ID  Blob idx  Name\r\n\
0x0a1b2c3d  0x00000000deadbeef  000      0000      Mono.Android\r\n\
\n\
bad line\n\
0xzz  0x1  1  2  N\n\
0x1  0x2  010      0012      System.Runtime\n";
    let entries: Vec<_> = StoreManifest::new(manifest).collect();
    assert_eq!(entries.len(), 4);
    assert_eq!(
        entries[0].as_ref().unwrap(),
        &ManifestEntry {
            hash32: 0x0a1b_2c3d,
            hash64: 0xdead_beef,
            store_id: 0,
            index: 0,
            name: b"Mono.Android"
        }
    );
    assert!(entries[1].is_err() && entries[2].is_err());
    assert_eq!(
        entries[3].as_ref().unwrap(),
        &ManifestEntry {
            hash32: 1,
            hash64: 2,
            store_id: 10,
            index: 12,
            name: b"System.Runtime"
        }
    );
}

#[test]
fn hostile_stores() {
    let assemblies: &[(&str, &[u8])] = &[("A.dll", b"MZ-a"), ("B.dll", b"MZ-b")];
    let good = store(0x8001_0003, 9, assemblies);
    // Bad magic, unknown format, an index size that does not divide, an
    // unknown entry width.
    let mut d = good.clone();
    d[0] = b'Y';
    assert!(matches!(
        AssemblyStore::parse(&d),
        Err(Error::BadMagic { .. })
    ));
    let mut d = good.clone();
    d[4..8].copy_from_slice(&0x8001_0004_u32.to_le_bytes());
    assert!(matches!(
        AssemblyStore::parse(&d),
        Err(Error::Unsupported { .. })
    ));
    let mut d = good.clone();
    d[16..20].copy_from_slice(&37_u32.to_le_bytes());
    assert!(matches!(
        AssemblyStore::parse(&d),
        Err(Error::Malformed { .. })
    ));
    let mut d = good.clone();
    d[16..20].copy_from_slice(&40_u32.to_le_bytes());
    assert!(matches!(
        AssemblyStore::parse(&d),
        Err(Error::Unsupported { .. })
    ));
    // An entry count far above what the store holds: the index and the
    // descriptors clamp, and the walk ends with an error.
    let mut d = good.clone();
    d[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    let s = AssemblyStore::parse(&d).unwrap();
    assert!(s.descriptors().len() < 3);
    let walked: Vec<_> = s.assemblies().take(10).collect();
    assert!(walked.last().unwrap().is_err());
    // An image outside the store.
    let mut d = good.clone();
    let desc = 20 + 4 * 9;
    d[desc + 8..desc + 12].copy_from_slice(&u32::MAX.to_le_bytes());
    let s = AssemblyStore::parse(&d).unwrap();
    let a = s.assemblies().next().unwrap().unwrap();
    assert!(matches!(s.image(&a), Err(Error::OutOfBounds { .. })));
    // Truncated anywhere.
    for len in 0..good.len() {
        if let Ok(s) = AssemblyStore::parse(&good[..len]) {
            for a in s.assemblies().flatten() {
                let mut scratch = Vec::new();
                let _ = s.read(&a, &mut scratch, &Limits::NONE);
            }
            let _ = s.index().iter().count();
        }
    }
}

/// Builds a 64-bit (or 32-bit) little-endian shared object whose
/// sections are a null section, `.shstrtab`, `.dynstr`, `.dynsym` (one
/// null symbol and `symbol` if given: name, value, size, section) and a
/// section named `section` holding `payload` at address 0x1000.
fn elf(
    wide: bool,
    section: &str,
    payload: &[u8],
    symbol: Option<(&str, u64, u64, u16)>,
) -> Vec<u8> {
    let mut shstr = vec![0_u8];
    let name = |s: &str, t: &mut Vec<u8>| {
        let at = t.len() as u32;
        t.extend_from_slice(s.as_bytes());
        t.push(0);
        at
    };
    let n_shstr = name(".shstrtab", &mut shstr);
    let n_dynstr = name(".dynstr", &mut shstr);
    let n_dynsym = name(".dynsym", &mut shstr);
    let n_payload = name(section, &mut shstr);
    let mut dynstr = vec![0_u8];
    let mut syms = vec![0_u8; if wide { 24 } else { 16 }];
    if let Some((sname, value, size, shndx)) = symbol {
        let at = name(sname, &mut dynstr);
        if wide {
            syms.extend_from_slice(&at.to_le_bytes());
            syms.extend_from_slice(&[0x11, 0]);
            syms.extend_from_slice(&shndx.to_le_bytes());
            syms.extend_from_slice(&value.to_le_bytes());
            syms.extend_from_slice(&size.to_le_bytes());
        } else {
            syms.extend_from_slice(&at.to_le_bytes());
            syms.extend_from_slice(&(value as u32).to_le_bytes());
            syms.extend_from_slice(&(size as u32).to_le_bytes());
            syms.extend_from_slice(&[0x11, 0]);
            syms.extend_from_slice(&shndx.to_le_bytes());
        }
    }
    let hsize = if wide { 64 } else { 52 };
    let mut out = vec![0_u8; hsize];
    let place = |b: &[u8], out: &mut Vec<u8>| {
        let at = out.len() as u64;
        out.extend_from_slice(b);
        at
    };
    let o_shstr = place(&shstr, &mut out);
    let o_dynstr = place(&dynstr, &mut out);
    let o_dynsym = place(&syms, &mut out);
    let o_payload = place(payload, &mut out);
    let shoff = out.len() as u64;
    // name, type, addr, offset, size, link
    let sections = [
        (0, 0, 0, 0, 0, 0),
        (n_shstr, 3, 0, o_shstr, shstr.len() as u64, 0),
        (n_dynstr, 3, 0, o_dynstr, dynstr.len() as u64, 0),
        (n_dynsym, 11, 0, o_dynsym, syms.len() as u64, 2),
        (n_payload, 1, 0x1000, o_payload, payload.len() as u64, 0),
    ];
    for (n, t, addr, off, size, link) in sections {
        if wide {
            out.extend_from_slice(&n.to_le_bytes());
            out.extend_from_slice(&(t as u32).to_le_bytes());
            out.extend_from_slice(&0_u64.to_le_bytes());
            out.extend_from_slice(&(addr as u64).to_le_bytes());
            out.extend_from_slice(&off.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&(link as u32).to_le_bytes());
            out.extend_from_slice(&[0; 4 + 8 + 8]);
        } else {
            for v in [
                n,
                t as u32,
                0,
                addr as u32,
                off as u32,
                size as u32,
                link as u32,
                0,
                0,
                0,
            ] {
                out.extend_from_slice(&v.to_le_bytes());
            }
        }
    }
    out[..4].copy_from_slice(b"\x7fELF");
    out[4] = if wide { 2 } else { 1 };
    out[5] = 1;
    out[6] = 1;
    out[16..18].copy_from_slice(&3_u16.to_le_bytes());
    if wide {
        out[18..20].copy_from_slice(&183_u16.to_le_bytes());
        out[40..48].copy_from_slice(&shoff.to_le_bytes());
        out[52..54].copy_from_slice(&64_u16.to_le_bytes());
        out[58..60].copy_from_slice(&64_u16.to_le_bytes());
        out[60..62].copy_from_slice(&5_u16.to_le_bytes());
        out[62..64].copy_from_slice(&1_u16.to_le_bytes());
    } else {
        out[18..20].copy_from_slice(&40_u16.to_le_bytes());
        out[32..36].copy_from_slice(&(shoff as u32).to_le_bytes());
        out[40..42].copy_from_slice(&52_u16.to_le_bytes());
        out[46..48].copy_from_slice(&40_u16.to_le_bytes());
        out[48..50].copy_from_slice(&5_u16.to_le_bytes());
        out[50..52].copy_from_slice(&1_u16.to_le_bytes());
    }
    out
}

fn found(data: &[u8]) -> &[u8] {
    &data[find_in_elf_payload(data).unwrap()]
}

#[test]
fn the_symbol_comes_first_then_the_section() {
    let payload = b"0123456789";
    for wide in [true, false] {
        // The symbol covers bytes 2..6 of the section.
        let e = elf(
            wide,
            "payload",
            payload,
            Some(("_assembly_store", 0x1002, 4, 4)),
        );
        assert_eq!(found(&e), b"2345");
        // A size of zero covers the rest of the section.
        let e = elf(
            wide,
            "payload",
            payload,
            Some(("_assembly_store", 0x1003, 0, 4)),
        );
        assert_eq!(found(&e), b"3456789");
        // Without the symbol: the section named payload.
        let e = elf(wide, "payload", payload, Some(("other", 0x1003, 0, 4)));
        assert_eq!(found(&e), payload);
        // The symbol in any section.
        let e = elf(
            wide,
            ".data",
            payload,
            Some(("_assembly_store", 0x1000, 10, 4)),
        );
        assert_eq!(found(&e), payload);
    }
}

#[test]
fn hostile_libraries() {
    let payload = b"0123456789";
    // A symbol before, past or overlapping the end of its section, or
    // in no section.
    for sym in [
        ("_assembly_store", 0xfff, 1, 4),
        ("_assembly_store", 0x100a, 0, 4),
        ("_assembly_store", 0x1008, 3, 4),
        ("_assembly_store", 0x1000, 1, 0),
        ("_assembly_store", 0x1000, 1, 0xfff1),
        ("_assembly_store", 0x1000, 1, 9),
    ] {
        let e = elf(true, "payload", payload, Some(sym));
        assert!(
            matches!(find_in_elf_payload(&e), Err(Error::Malformed { .. })),
            "{sym:?}"
        );
    }
    // Neither the symbol nor the section.
    let e = elf(true, ".data", payload, None);
    assert!(matches!(
        find_in_elf_payload(&e),
        Err(Error::NotFound { .. })
    ));
    // Not a shared object, big endian, unknown class, not ELF.
    let mut e = elf(true, "payload", payload, None);
    e[16] = 2;
    assert!(matches!(
        find_in_elf_payload(&e),
        Err(Error::Unsupported { .. })
    ));
    let mut e = elf(true, "payload", payload, None);
    e[5] = 2;
    assert!(matches!(
        find_in_elf_payload(&e),
        Err(Error::Unsupported { .. })
    ));
    let mut e = elf(true, "payload", payload, None);
    e[4] = 3;
    assert!(matches!(
        find_in_elf_payload(&e),
        Err(Error::Unsupported { .. })
    ));
    assert!(matches!(
        find_in_elf_payload(b"\x7fELG"),
        Err(Error::BadMagic { .. })
    ));
    // Truncated anywhere.
    let e = elf(
        false,
        "payload",
        payload,
        Some(("_assembly_store", 0x1002, 4, 4)),
    );
    for len in 0..e.len() {
        let _ = find_in_elf_payload(&e[..len]);
    }
    // A payload section past the end.
    let mut e = elf(true, "payload", payload, None);
    let shoff = u64::from_le_bytes(e[40..48].try_into().unwrap()) as usize;
    let size_at = shoff + 4 * 64 + 32;
    e[size_at..size_at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        find_in_elf_payload(&e),
        Err(Error::OutOfBounds { .. })
    ));
}

#[test]
fn debug_and_config_data_are_present_by_their_offset() {
    // The runtime takes a span whose offset is not zero, whatever its size.
    let mut data = store(0x8001_0003, 9, &[("A.dll", b"MZ-a")]);
    let desc = 20 + 2 * 9;
    // Debug: offset 0, size 5. Config: offset 24, size 0.
    data[desc + 12..desc + 16].copy_from_slice(&0_u32.to_le_bytes());
    data[desc + 16..desc + 20].copy_from_slice(&5_u32.to_le_bytes());
    data[desc + 20..desc + 24].copy_from_slice(&24_u32.to_le_bytes());
    data[desc + 24..desc + 28].copy_from_slice(&0_u32.to_le_bytes());
    let s = AssemblyStore::parse(&data).unwrap();
    let a = s.assemblies().next().unwrap().unwrap();
    assert_eq!((a.debug, a.config), (None, Some(Span::new(24, 0))));
}
