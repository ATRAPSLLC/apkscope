use super::*;

/// A length-delimited protobuf field.
fn ld(number: u32, bytes: &[u8]) -> Vec<u8> {
    let mut v = vec![(number << 3 | 2) as u8, bytes.len() as u8];
    v.extend_from_slice(bytes);
    v
}

/// A varint protobuf field (small values).
fn vi(number: u32, value: u8) -> Vec<u8> {
    vec![(number << 3) as u8, value]
}

#[test]
fn toc_variants_sets_and_apks() {
    let split = |path: &[u8], id: &[u8], master: bool| {
        let mut meta = ld(1, id);
        if master {
            meta.extend(vi(2, 1));
        }
        [ld(2, path), ld(3, &meta)].concat()
    };
    let standalone = [
        ld(2, b"standalones/standalone.apk"),
        ld(4, &[ld(1, b"base"), ld(3, b"x86")].concat()),
    ]
    .concat();
    let set = [
        ld(1, &ld(1, b"base")),
        ld(2, &split(b"splits/base-master.apk", b"", true)),
        ld(
            2,
            &split(b"splits/base-xxhdpi.apk", b"config.xxhdpi", false),
        ),
    ]
    .concat();
    let v1 = [ld(2, &set), vi(3, 1)].concat();
    let v2 = [
        ld(2, &[ld(1, &ld(1, b"base")), ld(2, &standalone)].concat()),
        vi(3, 0),
    ]
    .concat();
    let toc = [ld(1, &v2), ld(1, &v1), ld(4, b"org.dexscope")].concat();
    let t = Toc::new(&toc);
    assert_eq!(t.package_name().unwrap(), Some(&b"org.dexscope"[..]));
    let variants: Vec<_> = t.variants().map(|v| v.unwrap()).collect();
    assert_eq!(
        variants
            .iter()
            .map(|v| v.number().unwrap())
            .collect::<Vec<_>>(),
        [0, 1]
    );
    let sets: Vec<_> = variants[1].apk_sets().map(|s| s.unwrap()).collect();
    assert_eq!(sets[0].module_name().unwrap(), Some(&b"base"[..]));
    let apks: Vec<_> = sets[0].apks().map(|a| a.unwrap()).collect();
    assert_eq!(apks[0].path, Some(&b"splits/base-master.apk"[..]));
    assert_eq!((apks[0].role, apks[0].master), (Some(ApkRole::Split), true));
    assert_eq!(
        (apks[1].split_id, apks[1].master),
        (Some(&b"config.xxhdpi"[..]), false)
    );
    let s: Vec<_> = variants[0]
        .apk_sets()
        .next()
        .unwrap()
        .unwrap()
        .apks()
        .map(|a| a.unwrap())
        .collect();
    assert_eq!(
        (s[0].role, s[0].split_id),
        (Some(ApkRole::Standalone), Some(&b"x86"[..]))
    );
    // A singular field given twice: the last wins.
    let twice = [ld(4, b"first"), ld(4, b"second")].concat();
    assert_eq!(
        Toc::new(&twice).package_name().unwrap(),
        Some(&b"second"[..])
    );
    // A broken field is an error of the walk.
    let bad = [ld(1, &v1), vec![0x0a, 0x7f]].concat();
    assert!(Toc::new(&bad).variants().any(|v| v.is_err()));
}

#[test]
fn json_indexes() {
    let limits = Limits::NONE.with_value_depth(8);
    let x = br#"{"xapk_version": 2, "package_name": "org.dexscope", "version_code": "7",
        "version_name": "1.0", "split_apks": [{"file": "org.dexscope.apk", "id": "base"},
        {"file": "config.arm64_v8a.apk", "id": "config.arm64_v8a"}]}"#;
    let m = XapkManifest::parse(x, &limits).unwrap();
    assert_eq!(
        m.package_name().unwrap().unwrap().to_string(),
        "org.dexscope"
    );
    assert_eq!(m.version_code().unwrap().unwrap().to_string(), "7");
    assert_eq!(m.version_name().unwrap().unwrap().to_string(), "1.0");
    let splits: Vec<_> = m.split_apks().unwrap().map(|s| s.unwrap()).collect();
    assert_eq!(splits.len(), 2);
    assert_eq!(splits[1].file.unwrap().to_string(), "config.arm64_v8a.apk");
    assert_eq!(splits[0].id.unwrap().to_string(), "base");
    assert_eq!(m.field("xapk_version").unwrap().unwrap().to_string(), "2");
    let a = br#"{"apkm_version": 5, "pname": "org.dexscope", "versioncode": 7, "release_version": "1.0"}"#;
    let i = ApkmInfo::parse(a, &limits).unwrap();
    assert_eq!(
        i.package_name().unwrap().unwrap().to_string(),
        "org.dexscope"
    );
    assert_eq!(i.version_code().unwrap().unwrap().to_string(), "7");
    assert_eq!(i.version_name().unwrap().unwrap().to_string(), "1.0");
    // Nesting past the limit.
    assert!(XapkManifest::parse(b"[[[[[[[[[[]]]]]]]]]]", &limits).is_err());
}

/// A stored ZIP of `entries` (name, data).
fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut d = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let at = d.len() as u32;
        let crc = crate::hash::crc32(data);
        let fixed = |sig: u32, central: bool| {
            let mut h = sig.to_le_bytes().to_vec();
            if central {
                h.extend_from_slice(&20_u16.to_le_bytes());
            }
            h.extend_from_slice(&20_u16.to_le_bytes());
            h.extend_from_slice(&[0; 4]);
            h.extend_from_slice(&[0; 4]);
            h.extend_from_slice(&crc.to_le_bytes());
            h.extend_from_slice(&(data.len() as u32).to_le_bytes());
            h.extend_from_slice(&(data.len() as u32).to_le_bytes());
            h.extend_from_slice(&(name.len() as u16).to_le_bytes());
            h.extend_from_slice(&0_u16.to_le_bytes());
            if central {
                // Comment length, disk, internal and external attributes.
                h.extend_from_slice(&[0; 6]);
                h.extend_from_slice(&[0; 4]);
                h.extend_from_slice(&at.to_le_bytes());
            }
            h.extend_from_slice(name.as_bytes());
            h
        };
        d.extend(fixed(0x0403_4b50, false));
        d.extend_from_slice(data);
        central.extend(fixed(0x0201_4b50, true));
    }
    let cd = d.len() as u32;
    d.extend_from_slice(&central);
    d.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    d.extend_from_slice(&[0; 4]);
    d.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    d.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    d.extend_from_slice(&(central.len() as u32).to_le_bytes());
    d.extend_from_slice(&cd.to_le_bytes());
    d.extend_from_slice(&0_u16.to_le_bytes());
    d
}

#[test]
fn kinds_members_and_modules() {
    // An index of each kind: the APK set's wins, then the APKM's.
    let all = zip(&[
        ("manifest.json", b"{}"),
        ("info.json", b"{}"),
        ("toc.pb", b""),
        ("a.apk", b"x"),
        ("d/b.apk", b"y"),
    ]);
    let z = Zip::parse(&all, &Limits::NONE).unwrap();
    let b = Bundle::parse(&z).unwrap();
    assert_eq!(b.kind(), BundleKind::Apks);
    assert_eq!(b.members().count(), 2);
    let two = zip(&[
        ("manifest.json", b"{}"),
        ("info.json", b"{}"),
        ("a.apk", b"x"),
    ]);
    let z = Zip::parse(&two, &Limits::NONE).unwrap();
    assert_eq!(Bundle::parse(&z).unwrap().kind(), BundleKind::Apkm);
    // An XAPK's members are its root APKs; its expansions are under
    // Android/obb/.
    let x = zip(&[
        ("manifest.json", b"{}"),
        ("a.apk", b"x"),
        ("d/b.apk", b"y"),
        ("Android/obb/p/main.obb", b"o"),
        ("Android/obb/p/", b""),
    ]);
    let z = Zip::parse(&x, &Limits::NONE).unwrap();
    let b = Bundle::parse(&z).unwrap();
    assert_eq!(
        (b.kind(), b.members().count(), b.expansions().count()),
        (BundleKind::Xapk, 1, 1)
    );
    // No APK: no bundle.
    let none = zip(&[("manifest.json", b"{}")]);
    let z = Zip::parse(&none, &Limits::NONE).unwrap();
    assert!(Bundle::parse(&z).is_none());
    // AAB modules are directories one level deep holding a manifest.
    let aab = zip(&[
        ("BundleConfig.pb", b""),
        ("base/manifest/AndroidManifest.xml", b""),
        ("base/dex/classes.dex", b""),
        ("base/dex/x/classes2.dex", b""),
        ("base/resources.pb", b""),
        ("a/b/manifest/AndroidManifest.xml", b""),
        ("/manifest/AndroidManifest.xml", b""),
        ("feature/manifest/AndroidManifest.xml", b""),
    ]);
    let z = Zip::parse(&aab, &Limits::NONE).unwrap();
    let a = Aab::parse(&z).unwrap();
    let modules: Vec<_> = a.modules().map(|m| m.name().to_vec()).collect();
    assert_eq!(modules, [b"base".to_vec(), b"feature".to_vec()]);
    let base = a.modules().next().unwrap();
    assert_eq!(base.dex().count(), 1);
    assert_eq!(base.entries().count(), 4);
    assert!(a.modules().nth(1).unwrap().resources().is_none());
}
