use super::*;
use crate::{
    arsc::config::{Config, DENSITY_HIGH},
    res::value::{ResId, Value},
};

/// A UTF-8 string pool chunk.
fn pool(strings: &[&str]) -> Vec<u8> {
    let mut data = Vec::new();
    let mut offsets = Vec::new();
    for s in strings {
        offsets.push(data.len() as u32);
        data.push(s.len() as u8);
        data.push(s.len() as u8);
        data.extend_from_slice(s.as_bytes());
        data.push(0);
    }
    while data.len() % 4 != 0 {
        data.push(0);
    }
    let start = 28 + 4 * strings.len();
    let mut d = Vec::new();
    d.extend_from_slice(&1_u16.to_le_bytes());
    d.extend_from_slice(&28_u16.to_le_bytes());
    d.extend_from_slice(&((start + data.len()) as u32).to_le_bytes());
    d.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    d.extend_from_slice(&0_u32.to_le_bytes());
    d.extend_from_slice(&(1_u32 << 8).to_le_bytes());
    d.extend_from_slice(&(start as u32).to_le_bytes());
    d.extend_from_slice(&0_u32.to_le_bytes());
    for o in offsets {
        d.extend_from_slice(&o.to_le_bytes());
    }
    d.extend_from_slice(&data);
    d
}

fn chunk(t: u16, header: &[u8], body: &[u8]) -> Vec<u8> {
    let h = 8 + header.len();
    let mut d = Vec::new();
    d.extend_from_slice(&t.to_le_bytes());
    d.extend_from_slice(&(h as u16).to_le_bytes());
    d.extend_from_slice(&((h + body.len()) as u32).to_le_bytes());
    d.extend_from_slice(header);
    d.extend_from_slice(body);
    d
}

fn words(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn spec(id: u8, count: u32) -> Vec<u8> {
    let mut h = vec![id, 0, 0, 0];
    h.extend_from_slice(&count.to_le_bytes());
    chunk(0x0202, &h, &vec![0; 4 * count as usize])
}

/// A type chunk with a 64-byte configuration of `density` and `count`
/// 32-bit offsets, entries of integer values (`None` for an absent entry).
fn ty(id: u8, density: u16, values: &[Option<u32>]) -> Vec<u8> {
    typed(id, density, 0x10, values)
}

/// A type chunk as [`ty`] builds it, its values of type `data_type`.
fn typed(id: u8, density: u16, data_type: u8, values: &[Option<u32>]) -> Vec<u8> {
    let mut offsets = Vec::new();
    let mut entries = Vec::new();
    for (k, v) in values.iter().enumerate() {
        match v {
            Some(v) => {
                offsets.push(entries.len() as u32);
                entries.extend_from_slice(&8_u16.to_le_bytes());
                entries.extend_from_slice(&0_u16.to_le_bytes());
                entries.extend_from_slice(&(k as u32).to_le_bytes());
                entries.extend_from_slice(&[8, 0, 0, data_type]);
                entries.extend_from_slice(&v.to_le_bytes());
            }
            None => offsets.push(u32::MAX),
        }
    }
    let mut config = [0_u8; 64];
    config[0..4].copy_from_slice(&64_u32.to_le_bytes());
    config[14..16].copy_from_slice(&density.to_le_bytes());
    let mut h = vec![id, 0, 0, 0];
    h.extend_from_slice(&(values.len() as u32).to_le_bytes());
    h.extend_from_slice(&((8 + 12 + 64 + 4 * values.len()) as u32).to_le_bytes());
    h.extend_from_slice(&config);
    let mut body = words(&offsets);
    body.extend_from_slice(&entries);
    chunk(0x0201, &h, &body)
}

/// A package of id `id` with a 288-byte header (`typeIdOffset` 0), its
/// type and key pools first, then `children`.
fn package(id: u32, children: &[Vec<u8>]) -> Vec<u8> {
    package_with(id, 0, children)
}

fn package_with(id: u32, type_id_offset: u32, children: &[Vec<u8>]) -> Vec<u8> {
    package_typed(id, type_id_offset, &["integer", "string"], children)
}

/// A package as [`package_with`] builds it, its type pool `type_names`.
fn package_typed(
    id: u32,
    type_id_offset: u32,
    type_names: &[&str],
    children: &[Vec<u8>],
) -> Vec<u8> {
    let types = pool(type_names);
    let keys = pool(&["a", "b", "c"]);
    let mut h = Vec::new();
    h.extend_from_slice(&id.to_le_bytes());
    let mut name = [0_u8; 256];
    for (i, c) in "org.dexscope.t".encode_utf16().enumerate() {
        name[2 * i..2 * i + 2].copy_from_slice(&c.to_le_bytes());
    }
    h.extend_from_slice(&name);
    h.extend_from_slice(&288_u32.to_le_bytes());
    h.extend_from_slice(&0_u32.to_le_bytes());
    h.extend_from_slice(&((288 + types.len()) as u32).to_le_bytes());
    h.extend_from_slice(&0_u32.to_le_bytes());
    h.extend_from_slice(&type_id_offset.to_le_bytes());
    let mut body = types;
    body.extend_from_slice(&keys);
    for c in children {
        body.extend_from_slice(c);
    }
    chunk(0x0200, &h, &body)
}

/// A table of the packages, declaring `count` of them, with a global pool.
fn table(count: u32, global: Option<Vec<u8>>, packages: &[Vec<u8>]) -> Vec<u8> {
    let mut body = global.unwrap_or_default();
    for p in packages {
        body.extend_from_slice(p);
    }
    chunk(0x0002, &count.to_le_bytes(), &body)
}

/// The clean package: type 1 (integer) with entries a = 7 (default) and
/// a = 9 (hdpi).
fn clean_package() -> Vec<u8> {
    package(
        0x7f,
        &[
            spec(1, 1),
            ty(1, 0, &[Some(7)]),
            ty(1, DENSITY_HIGH, &[Some(9)]),
        ],
    )
}

fn clean() -> Vec<u8> {
    table(1, Some(pool(&["s"])), &[clean_package()])
}

const APIS: [u32; 13] = [21, 24, 25, 26, 27, 28, 29, 30, 31, 33, 34, 35, 37];

/// The API levels among [`APIS`] that refuse `data`.
fn refused(data: &[u8]) -> Vec<u32> {
    let arsc = Arsc::parse(data, &Limits::NONE).unwrap();
    let refusing: Vec<u32> = arsc
        .refusals()
        .map(|(platform, _)| platform.level())
        .collect();
    assert!(Platform::studied().all(|platform| {
        refusing.contains(&platform.level()) == arsc.android_refusal(platform).is_some()
    }));
    APIS.iter()
        .copied()
        .filter(|api| refusing.contains(api))
        .collect()
}

fn faults(data: &[u8]) -> Vec<TableFault> {
    let arsc = Arsc::parse(data, &Limits::NONE).unwrap();
    arsc.faults().map(|(f, _)| f).collect()
}

fn range(first: u32, last: u32) -> Vec<u32> {
    APIS.iter()
        .copied()
        .filter(|&a| a >= first && a <= last)
        .collect()
}

#[test]
fn clean_table_reads_and_resolves() {
    let d = clean();
    let arsc = Arsc::parse(&d, &Limits::NONE).unwrap();
    assert!(arsc.notes().is_empty() && arsc.faults().next().is_none());
    assert_eq!(refused(&d), Vec::<u32>::new());
    assert_eq!((arsc.package_count(), arsc.header().chunk_type()), (1, 2));
    assert_eq!(arsc.strings().unwrap().get(0).unwrap().as_str(), Some("s"));
    let p = arsc.package(0x7f).unwrap();
    assert_eq!(
        (p.id(), p.name().to_string(), p.type_id_offset()),
        (0x7f, "org.dexscope.t".into(), 0)
    );
    assert!(p.name().eq_str("org.dexscope.t") && !p.name().is_empty());
    assert_eq!(
        p.type_strings().unwrap().get(1).unwrap().as_str(),
        Some("string")
    );
    assert_eq!(p.key_strings().unwrap().get(0).unwrap().as_str(), Some("a"));
    assert_eq!(p.types().count(), 2);
    assert_eq!(p.type_spec(1).unwrap().header().entry_count(), 1);
    assert!(arsc.package(0x01).is_none());
    let id = ResId(0x7f01_0000);
    assert_eq!(arsc.candidates(id).count(), 2);
    let mdpi = Config::default().with_density(160);
    let hdpi = Config::default().with_density(DENSITY_HIGH);
    let at = |c: &Config| {
        arsc.resolve(id, c)
            .unwrap()
            .unwrap()
            .value()
            .unwrap()
            .value()
    };
    // For mdpi the default (counted as mdpi) is closest; for hdpi, hdpi.
    assert_eq!(at(&mdpi), Value::Int(7));
    assert_eq!(at(&hdpi), Value::Int(9));
    let r = arsc.resolve(id, &hdpi).unwrap().unwrap();
    assert_eq!(
        (r.config().density(), r.spec_flags),
        (DENSITY_HIGH, Some(0))
    );
    assert_eq!(arsc.resolve(ResId(0x7f01_0001), &mdpi).unwrap(), None);
    assert_eq!(arsc.resolve(ResId(0x7f02_0000), &mdpi).unwrap(), None);
}

#[test]
fn references_are_followed() {
    // a -> b -> 5; c refers to itself.
    let refs = {
        let mut d = Vec::new();
        let mut offsets = Vec::new();
        for (k, (t, v)) in [(1_u8, 0x7f01_0001_u32), (0x10, 5), (1, 0x7f01_0002)]
            .iter()
            .enumerate()
        {
            offsets.push(d.len() as u32);
            d.extend_from_slice(&8_u16.to_le_bytes());
            d.extend_from_slice(&0_u16.to_le_bytes());
            d.extend_from_slice(&(k as u32).to_le_bytes());
            d.extend_from_slice(&[8, 0, 0, *t]);
            d.extend_from_slice(&v.to_le_bytes());
        }
        let mut config = [0_u8; 64];
        config[0..4].copy_from_slice(&64_u32.to_le_bytes());
        let mut h = vec![1, 0, 0, 0];
        h.extend_from_slice(&3_u32.to_le_bytes());
        h.extend_from_slice(&((8 + 12 + 64 + 12) as u32).to_le_bytes());
        h.extend_from_slice(&config);
        let mut body = words(&offsets);
        body.extend_from_slice(&d);
        chunk(0x0201, &h, &body)
    };
    let d = table(1, Some(pool(&["s"])), &[package(0x7f, &[spec(1, 3), refs])]);
    let arsc = Arsc::parse(&d, &Limits::NONE).unwrap();
    let c = Config::default();
    let end = arsc.resolve_value(ResId(0x7f01_0000), &c).unwrap().unwrap();
    assert_eq!(end.value().unwrap().value(), Value::Int(5));
    let own = arsc.resolve_value(ResId(0x7f01_0002), &c).unwrap().unwrap();
    assert_eq!(own.value().unwrap().data, 0x7f01_0002);
    let limited = Arsc::parse(&d, &Limits::NONE.with_reference_depth(0)).unwrap();
    assert!(matches!(
        limited.resolve_value(ResId(0x7f01_0000), &c),
        Err(Error::LimitExceeded {
            what: "reference_depth",
            ..
        })
    ));
}

#[test]
fn global_pool_and_package_counts() {
    let no_pool = table(1, None, &[clean_package()]);
    assert_eq!(faults(&no_pool), [TableFault::NoGlobalPool]);
    assert_eq!(refused(&no_pool), range(21, 27));
    let few = table(2, Some(pool(&["s"])), &[clean_package()]);
    assert_eq!(faults(&few), [TableFault::TooFewPackages]);
    assert_eq!(refused(&few), range(21, 27));
    let arsc = Arsc::parse(&few, &Limits::NONE).unwrap();
    assert!(arsc.notes().contains(NoteKind::PackageCountDiffers));
    let many = table(0, Some(pool(&["s"])), &[clean_package()]);
    assert_eq!(faults(&many), [TableFault::TooManyPackages]);
    assert_eq!(refused(&many), range(21, 37));
    // A UTF-8 pool whose last byte is not NUL: every release.
    let mut bad = pool(&["s"]);
    let n = bad.len();
    bad[n - 1] = 1;
    let d = table(1, Some(bad), &[clean_package()]);
    let arsc = Arsc::parse(&d, &Limits::NONE).unwrap();
    assert!(matches!(
        arsc.android_refusal(Platform::api(21)),
        Some(TableRefusal::Pool {
            fault: PoolFault::LastUtf8Unterminated,
            ..
        })
    ));
}

#[test]
fn chunk_walk_faults() {
    // Four bytes left after the last chunk of the package: Android 9 to 11.
    let mut p = clean_package();
    p.extend_from_slice(&[0; 4]);
    let n = p.len() as u32;
    p[4..8].copy_from_slice(&n.to_le_bytes());
    let d = table(1, Some(pool(&["s"])), &[p]);
    assert_eq!(faults(&d), [TableFault::LaterChunkRoom]);
    assert_eq!(refused(&d), range(28, 30));
    // A child whose header size is below 8: every release.
    let mut odd = clean_package();
    let first_child = 288;
    odd[first_child + 2..first_child + 4].copy_from_slice(&4_u16.to_le_bytes());
    let d = table(1, Some(pool(&["s"])), &[odd]);
    assert_eq!(faults(&d), [TableFault::ChunkHeader]);
    assert_eq!(refused(&d), range(21, 37));
    // The first child runs past its package: Android 9 and later.
    let mut long = clean_package();
    let huge = 0x10000_u32;
    long[first_child + 4..first_child + 8].copy_from_slice(&huge.to_le_bytes());
    let d = table(1, Some(pool(&["s"])), &[long]);
    assert!(faults(&d).contains(&TableFault::FirstChunkRoom));
    assert_eq!(refused(&d), range(28, 37));
    // Bytes after the table: Android 9 and later read the top level on.
    let mut trailing = clean();
    trailing.extend_from_slice(&[0; 4]);
    assert_eq!(faults(&trailing), [TableFault::LaterChunkRoom]);
    assert_eq!(refused(&trailing), range(28, 30));
    let mut garbage = clean();
    garbage.extend_from_slice(&[9, 0, 4, 0, 8, 0, 0, 0]);
    assert_eq!(faults(&garbage), [TableFault::TopChunkHeader]);
    assert_eq!(refused(&garbage), range(28, 37));
    // A pool chunk before the table: Android 5 to 8.1 read it as the table.
    let mut first = pool(&["x"]);
    first.extend(clean());
    assert_eq!(faults(&first), [TableFault::FirstChunkNotTable]);
    assert_eq!(refused(&first), range(21, 27));
    // A table whose size runs past the data: every release, still read.
    let mut short = clean();
    short.truncate(short.len() - 16);
    let arsc = Arsc::parse(&short, &Limits::NONE).unwrap();
    assert!(arsc.faults().any(|(f, _)| f == TableFault::TableSize));
    assert!(arsc.notes().contains(NoteKind::DeclaredFileSize));
    assert_eq!(refused(&short), range(21, 37));
    // No table at all.
    assert!(matches!(
        Arsc::parse(&pool(&["x"]), &Limits::NONE),
        Err(Error::NotFound { .. })
    ));
}

#[test]
fn package_header_faults() {
    let mut big = clean_package();
    big[8..12].copy_from_slice(&300_u32.to_le_bytes());
    let d = table(1, Some(pool(&["s"])), &[big]);
    assert_eq!(
        faults(&d),
        [TableFault::PackageIdAbort, TableFault::PackageIdTooLarge]
    );
    let mut want = range(21, 27);
    want.push(37);
    assert_eq!(refused(&d), want);
    let offset = package_with(0x7f, 300, &[spec(1, 1), ty(1, 0, &[Some(7)])]);
    let d = table(1, Some(pool(&["s"])), &[offset]);
    assert!(faults(&d).contains(&TableFault::TypeIdOffsetTooLarge));
    assert!(faults(&d).contains(&TableFault::SpecIdOverflow));
    assert_eq!(refused(&d), range(28, 37));
    let mut pools = clean_package();
    pools[276..280].copy_from_slice(&0xffff_u32.to_le_bytes());
    let d = table(1, Some(pool(&["s"])), &[pools]);
    assert_eq!(faults(&d), [TableFault::PackagePoolOffsets]);
    assert_eq!(refused(&d), range(21, 27));
    let mut small = clean_package();
    small[2..4].copy_from_slice(&280_u16.to_le_bytes());
    let d = table(1, Some(pool(&["s"])), &[small]);
    assert_eq!(faults(&d), [TableFault::PackageHeaderSmall]);
}

#[test]
fn type_spec_and_type_faults() {
    // Spec flags past the spec but within the package's data: Android 5 to
    // 8.1 and 15 and later refuse; 9 to 14 compare with the package.
    let mut short_spec = spec(1, 1);
    short_spec[12..16].copy_from_slice(&40_u32.to_le_bytes());
    let filler = chunk(0x0042, &[], &[0; 200]);
    let d = table(
        1,
        Some(pool(&["s"])),
        &[package(0x7f, &[short_spec, ty(1, 0, &[Some(7)]), filler])],
    );
    assert!(faults(&d).contains(&TableFault::SpecEntriesPastSpecOld));
    assert!(faults(&d).contains(&TableFault::SpecEntriesPastSpec));
    assert!(!faults(&d).contains(&TableFault::SpecEntriesPastPackage));
    let mut want = range(21, 27);
    want.extend(range(35, 37));
    assert_eq!(refused(&d), want);
    // A type of 2 entries after a spec of 1: Android 5 to 7.1.
    let d = table(
        1,
        Some(pool(&["s"])),
        &[package(0x7f, &[spec(1, 1), ty(1, 0, &[Some(7), Some(8)])])],
    );
    assert_eq!(faults(&d), [TableFault::TypeCountDiffers]);
    assert_eq!(refused(&d), range(21, 25));
    // A type without a spec.
    let d = table(
        1,
        Some(pool(&["s"])),
        &[package(0x7f, &[ty(1, 0, &[Some(7)])])],
    );
    assert_eq!(faults(&d), [TableFault::TypeWithoutSpec]);
    assert_eq!(refused(&d), range(21, 37));
    let d = table(1, Some(pool(&["s"])), &[package(0x7f, &[ty(1, 0, &[])])]);
    assert_eq!(faults(&d), [TableFault::EmptyTypeWithoutSpec]);
    assert_eq!(refused(&d), range(28, 37));
    let d = table(
        1,
        Some(pool(&["s"])),
        &[package(0x7f, &[spec(1, 0), ty(1, 0, &[Some(7)])])],
    );
    assert_eq!(faults(&d), [TableFault::TypeAfterEmptySpec]);
    assert_eq!(refused(&d), range(21, 27));
    // Ids of zero.
    let d = table(1, Some(pool(&["s"])), &[package(0x7f, &[spec(0, 1)])]);
    assert_eq!(faults(&d), [TableFault::SpecIdZero]);
    // Entries that start unaligned.
    let mut t = ty(1, 0, &[Some(7)]);
    t[16..20].copy_from_slice(&90_u32.to_le_bytes());
    let d = table(1, Some(pool(&["s"])), &[package(0x7f, &[spec(1, 1), t])]);
    assert!(faults(&d).contains(&TableFault::TypeEntriesUnaligned));
    assert_eq!(refused(&d), range(28, 37));
    // 16-bit offsets in 8 bytes: three entries need 6, but 12 if read as
    // 32-bit, as Android 9 to 13 read them.
    let mut t = ty(1, 0, &[Some(7), Some(8)]);
    t[9] = 0x02;
    t[12..16].copy_from_slice(&3_u32.to_le_bytes());
    let d = table(1, Some(pool(&["s"])), &[package(0x7f, &[spec(1, 3), t])]);
    assert_eq!(faults(&d), [TableFault::TypeOffsetsOverlapWide]);
    assert_eq!(refused(&d), range(28, 33));
    // With the offsets too short for 16-bit ones as well: every release
    // from 9; `ResTable` sees 32-bit offsets past the chunk.
    let mut t = ty(1, 0, &[Some(7)]);
    t[9] = 0x02;
    t[12..16].copy_from_slice(&40_u32.to_le_bytes());
    let d = table(1, Some(pool(&["s"])), &[package(0x7f, &[spec(1, 40), t])]);
    let f = faults(&d);
    assert!(
        f.contains(&TableFault::TypeOffsetsOverlap) && f.contains(&TableFault::TypeOffsetsPastSize),
        "{f:?}"
    );
    assert_eq!(refused(&d), range(21, 37));
}

#[test]
fn library_overlayable_and_alias_faults() {
    let lib = |id: u32, count: u32| {
        let mut body = id.to_le_bytes().to_vec();
        body.extend_from_slice(&[0; 256]);
        chunk(0x0203, &count.to_le_bytes(), &body)
    };
    let with = |c: Vec<u8>| {
        table(
            1,
            Some(pool(&["s"])),
            &[package(0x7f, &[spec(1, 1), ty(1, 0, &[Some(7)]), c])],
        )
    };
    assert_eq!(faults(&with(lib(3, 1))), Vec::<TableFault>::new());
    assert_eq!(faults(&with(lib(255, 1))), [TableFault::LibraryId]);
    assert_eq!(refused(&with(lib(255, 1))), range(28, 37));
    assert_eq!(
        faults(&with(lib(256, 1))),
        [TableFault::LibraryIdOld, TableFault::LibraryId]
    );
    assert_eq!(faults(&with(lib(3, 2))), [TableFault::LibraryCount]);
    let overlayable = |name: &str| {
        let mut h = vec![0_u8; 1024];
        for (i, c) in name.encode_utf16().enumerate() {
            h[2 * i..2 * i + 2].copy_from_slice(&c.to_le_bytes());
        }
        let mut policy_header = 1_u32.to_le_bytes().to_vec();
        policy_header.extend_from_slice(&1_u32.to_le_bytes());
        let policy = chunk(0x0205, &policy_header, &0x7f01_0000_u32.to_le_bytes());
        chunk(0x0204, &h, &policy)
    };
    let one = table(
        1,
        Some(pool(&["s"])),
        &[package(
            0x7f,
            &[spec(1, 1), ty(1, 0, &[Some(7)]), overlayable("A")],
        )],
    );
    assert_eq!(faults(&one), Vec::<TableFault>::new());
    let arsc = Arsc::parse(&one, &Limits::NONE).unwrap();
    let o = arsc
        .package(0x7f)
        .unwrap()
        .chunks()
        .find_map(|c| match c {
            PackageChunk::Overlayable(o) => Some(o),
            _ => None,
        })
        .unwrap();
    assert_eq!(o.name().to_string(), "A");
    assert!(o.actor().is_empty());
    let policies: Vec<_> = o
        .policies()
        .map(|(f, ids)| (f, ids.collect::<Vec<_>>()))
        .collect();
    assert_eq!(policies, [(1, vec![ResId(0x7f01_0000)])]);
    let two = table(
        1,
        Some(pool(&["s"])),
        &[package(
            0x7f,
            &[
                spec(1, 1),
                ty(1, 0, &[Some(7)]),
                overlayable("A"),
                overlayable("A"),
            ],
        )],
    );
    assert_eq!(faults(&two), [TableFault::OverlayableDuplicate]);
    assert_eq!(refused(&two), range(29, 37));
    assert!(matches!(
        Arsc::parse(&two, &Limits::NONE.with_table_items(1)),
        Err(Error::LimitExceeded {
            what: "table_items",
            ..
        })
    ));
    let alias = |pairs: &[(u32, u32)], count: u32| {
        let body: Vec<u8> = pairs.iter().flat_map(|(s, f)| words(&[*s, *f])).collect();
        chunk(0x0206, &count.to_le_bytes(), &body)
    };
    let framework = |c: Vec<u8>| {
        table(
            1,
            Some(pool(&["s"])),
            &[package(0x01, &[spec(1, 1), ty(1, 0, &[Some(7)]), c])],
        )
    };
    assert_eq!(
        faults(&framework(alias(&[(0x01ff_0000, 0x0101_0000)], 1))),
        Vec::<TableFault>::new()
    );
    let dup = framework(alias(
        &[(0x01ff_0000, 0x0101_0000), (0x01ff_0001, 0x0101_0000)],
        2,
    ));
    assert_eq!(faults(&dup), [TableFault::StagedAliasDuplicate]);
    assert_eq!(refused(&dup), range(31, 37));
    let past = framework(alias(&[(0x01ff_0000, 0x0101_0000)], 2));
    assert_eq!(faults(&past), [TableFault::StagedAliasCount]);
    assert_eq!(refused(&past), range(33, 37));
    // Aliases outside the framework's package are not read.
    let app = table(
        1,
        Some(pool(&["s"])),
        &[package(0x7f, &[spec(1, 1), alias(&[(1, 2), (1, 2)], 9)])],
    );
    assert_eq!(faults(&app), Vec::<TableFault>::new());
    let fw = framework(alias(&[(0x01ff_0000, 0x0101_0000)], 1));
    let arsc = Arsc::parse(&fw, &Limits::NONE).unwrap();
    let pairs: Vec<_> = arsc
        .package(0x01)
        .unwrap()
        .chunks()
        .find_map(|c| match c {
            PackageChunk::StagedAlias(a) => Some(a.pairs().collect::<Vec<_>>()),
            _ => None,
        })
        .unwrap();
    assert_eq!(pairs, [(ResId(0x01ff_0000), ResId(0x0101_0000))]);
}

#[test]
fn every_fault_has_releases() {
    for f in TableFault::ALL {
        let (first, last) = f.releases();
        assert!(first >= 21 && first <= last, "{f:?}");
        assert!(f.applies(Platform::api(first)));
        assert!(!f.applies(Platform::api(first - 1)));
    }
}

#[test]
fn resource_names() {
    let d = clean();
    let arsc = Arsc::parse(&d, &Limits::NONE).unwrap();
    let name = |arsc: &Arsc<'_>, id: u32| {
        let mut s = String::new();
        let found = arsc.write_resource_name(ResId(id), &mut s).unwrap();
        (found, s)
    };
    assert_eq!(
        name(&arsc, 0x7f01_0000),
        (true, "org.dexscope.t:integer/a".to_owned())
    );
    assert_eq!(name(&arsc, 0x7f01_0009), (false, String::new()));
    assert_eq!(name(&arsc, 0x7e01_0000), (false, String::new()));
    // An empty package name: no separator before the type.
    let mut d = clean();
    let at = d
        .windows(6)
        .position(|w| w == [b'o', 0, b'r', 0, b'g', 0])
        .unwrap();
    d[at..at + 256].fill(0);
    let arsc = Arsc::parse(&d, &Limits::NONE).unwrap();
    assert_eq!(name(&arsc, 0x7f01_0000), (true, "integer/a".to_owned()));
}

#[test]
fn the_index_finds_what_the_walk_finds() {
    // Every table fixture, and two packages of one id with a type split
    // across them: an index within `table_items` and a walk past it give
    // the same candidates, names and resolution for every entry.
    let mut tables = Vec::new();
    for apk in ["arsc.apk", "compact.apk", "shared.apk", "sparse.apk"] {
        let d = std::fs::read(format!(
            "{}/tests/samples/arsc/{apk}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let zip = crate::zip::Zip::parse(&d, &Limits::NONE).unwrap();
        let e = zip.by_name(b"resources.arsc").unwrap();
        let mut scratch = Vec::new();
        tables.push(
            zip.read(&e, &mut scratch, &Limits::NONE)
                .unwrap()
                .data
                .to_vec(),
        );
    }
    tables.push(table(
        0,
        None,
        &[
            package(0x7f, &[spec(1, 2), ty(1, 0, &[Some(1), None])]),
            package(0x7f, &[ty(1, 240, &[None, Some(2)])]),
        ],
    ));
    for data in &tables {
        let indexed = Arsc::parse(data, &Limits::NONE).unwrap();
        let walked = Arsc::parse(data, &Limits::NONE.with_table_chunks(0)).unwrap();
        assert!(indexed.indexed && !walked.indexed);
        let config = Config::default();
        let mut n = 0;
        for p in indexed.packages() {
            for t in p.types() {
                for (index, _) in t.entries() {
                    let id = ResId((p.id() << 24) | (u32::from(t.id()) << 16) | u32::from(index));
                    let a: Vec<_> = indexed
                        .candidates(id)
                        .map(|(p, c, o)| (p.offset(), c.offset(), o))
                        .collect();
                    let b: Vec<_> = walked
                        .candidates(id)
                        .map(|(p, c, o)| (p.offset(), c.offset(), o))
                        .collect();
                    assert_eq!(a, b);
                    let (mut x, mut y) = (String::new(), String::new());
                    assert_eq!(
                        indexed.write_resource_name(id, &mut x).ok(),
                        walked.write_resource_name(id, &mut y).ok()
                    );
                    assert_eq!(x, y);
                    assert_eq!(
                        format!("{:?}", indexed.resolve(id, &config)),
                        format!("{:?}", walked.resolve(id, &config))
                    );
                    n += 1;
                }
            }
        }
        assert!(n > 0);
        assert_eq!(indexed.packages().count(), walked.packages().count());
    }
}

/// **A table names its files.** A string value of a type other than
/// `string` is a file of the package: a layout's `.xml` reads as binary XML,
/// a `raw` one as it is; a `string` value is text, no file. Each names its
/// resource, its type, by the type pool after `typeIdOffset`, and the
/// configuration of its entry: a layout's density variant is its own file.
#[test]
fn a_table_names_its_files() {
    let package = package_typed(
        0x7f,
        0,
        &["layout", "raw", "string"],
        &[
            spec(1, 1),
            typed(1, 0, 0x03, &[Some(0)]),
            typed(1, 320, 0x03, &[Some(3)]),
            spec(2, 1),
            typed(2, 0, 0x03, &[Some(1)]),
            spec(3, 1),
            typed(3, 0, 0x03, &[Some(2)]),
        ],
    );
    let data = table(
        1,
        Some(pool(&[
            "res/layout/main.xml",
            "res/raw/data.xml",
            "hello.xml",
            "res/layout-xhdpi-v4/main.xml",
        ])),
        &[package],
    );
    let arsc = Arsc::parse(&data, &Limits::NONE).unwrap();
    let package = arsc.package(0x7f).unwrap();
    assert!(package.type_name(1).unwrap().eq_str("layout"));
    assert!(package.type_name(0).is_none());
    assert!(package.type_name(4).is_none());
    let files: Vec<(u32, String, String, u16, bool)> = arsc
        .files()
        .map(|file| {
            (
                file.resource.0,
                file.type_name.unwrap().to_string(),
                file.path.to_string(),
                file.config.config().density(),
                file.is_xml(),
            )
        })
        .collect();
    assert_eq!(
        files,
        [
            (
                0x7f01_0000,
                "layout".to_owned(),
                "res/layout/main.xml".to_owned(),
                0,
                true
            ),
            (
                0x7f01_0000,
                "layout".to_owned(),
                "res/layout-xhdpi-v4/main.xml".to_owned(),
                320,
                true
            ),
            (
                0x7f02_0000,
                "raw".to_owned(),
                "res/raw/data.xml".to_owned(),
                0,
                false
            ),
        ]
    );
}
