use super::*;

/// A length-prefixed field.
fn lp(bytes: &[u8]) -> Vec<u8> {
    let mut v = (bytes.len() as u32).to_le_bytes().to_vec();
    v.extend_from_slice(bytes);
    v
}

fn list(items: &[Vec<u8>]) -> Vec<u8> {
    lp(&items.iter().flat_map(|i| lp(i)).collect::<Vec<u8>>())
}

fn alg(id: u32, bytes: &[u8]) -> Vec<u8> {
    let mut v = id.to_le_bytes().to_vec();
    v.extend(lp(bytes));
    v
}

fn attr(id: u32, value: &[u8]) -> Vec<u8> {
    let mut v = id.to_le_bytes().to_vec();
    v.extend_from_slice(value);
    v
}

/// A signer: digests, certificates, attributes; SDK bounds for v3.
fn signer(v3: Option<((u32, u32), (u32, u32))>, attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut sd = list(&[alg(0x0103, b"DIG256"), alg(0x0104, b"DIG512")]);
    sd.extend(list(&[b"CERT1".to_vec(), b"CERT2".to_vec()]));
    if let Some((signed, _)) = v3 {
        sd.extend_from_slice(&signed.0.to_le_bytes());
        sd.extend_from_slice(&signed.1.to_le_bytes());
    }
    sd.extend(list(attrs));
    let mut s = lp(&sd);
    if let Some((_, outer)) = v3 {
        s.extend_from_slice(&outer.0.to_le_bytes());
        s.extend_from_slice(&outer.1.to_le_bytes());
    }
    s.extend(list(&[
        alg(0x0103, b"SIG256"),
        alg(0x0104, b"SIG512"),
        alg(0x9999, b"X"),
    ]));
    s.extend(lp(b"PUBKEY"));
    s
}

#[test]
fn v2_signer_fields() {
    let block = list(&[signer(
        None,
        &[attr(ATTR_STRIPPING_PROTECTION, &3_u32.to_le_bytes())],
    )]);
    let b = SchemeBlock::new(&block, Scheme::V2, 0, block.len());
    let signers: Vec<_> = b.signers().unwrap().map(|s| s.unwrap()).collect();
    assert_eq!(signers.len(), 1);
    let s = signers[0];
    let digests: Vec<_> = s
        .digests()
        .map(|d| d.unwrap())
        .map(|d| (d.alg, d.bytes))
        .collect();
    assert_eq!(
        digests,
        [(0x0103, &b"DIG256"[..]), (0x0104, &b"DIG512"[..])]
    );
    let certs: Vec<_> = s.certificates().map(|c| c.unwrap().bytes).collect();
    assert_eq!(certs, [&b"CERT1"[..], &b"CERT2"[..]]);
    let a = s.attribute(ATTR_STRIPPING_PROTECTION).unwrap().unwrap();
    assert_eq!(a.value, 3_u32.to_le_bytes());
    assert_eq!(s.public_key(), b"PUBKEY");
    assert_eq!((s.sdk(), s.signed_sdk()), (None, None));
    assert_eq!(s.signatures().count(), 3);
    assert_eq!(
        &block[s.signed_data_offset()..][..s.signed_data().len()],
        s.signed_data()
    );
    // SHA-512 is preferred over SHA-256; the unknown id is skipped.
    let best = s.best_signature(Platform::LATEST).unwrap().unwrap();
    assert_eq!((best.alg, best.bytes), (0x0104, &b"SIG512"[..]));
    assert_eq!(s.lineage().unwrap(), None);
}

#[test]
fn v3_signer_bounds_and_lineage() {
    // A lineage of two levels.
    let level = |cert: &[u8], signed_alg: u32, flags: u32, alg_id: u32, sig: &[u8]| {
        let mut sd = lp(cert);
        sd.extend_from_slice(&signed_alg.to_le_bytes());
        let mut l = lp(&sd);
        l.extend_from_slice(&flags.to_le_bytes());
        l.extend_from_slice(&alg_id.to_le_bytes());
        l.extend(lp(sig));
        l
    };
    let mut por = 1_u32.to_le_bytes().to_vec();
    por.extend(lp(&level(b"OLD", 0, 0x1f, 0x0103, b"")));
    por.extend(lp(&level(b"CERT1", 0x0103, 0x0f, 0x0201, b"BYOLD")));
    let block = list(&[signer(
        Some(((28, 0x7fff_ffff), (28, 0x7fff_ffff))),
        &[attr(ATTR_PROOF_OF_ROTATION, &por)],
    )]);
    let b = SchemeBlock::new(&block, Scheme::V3, 0, block.len());
    let s = b.signers().unwrap().next().unwrap().unwrap();
    assert_eq!(
        (s.sdk(), s.signed_sdk()),
        (Some((28, 0x7fff_ffff)), Some((28, 0x7fff_ffff)))
    );
    let lineage = s.lineage().unwrap().unwrap();
    assert_eq!(lineage.version(), 1);
    let levels: Vec<_> = lineage
        .levels(&crate::Limits::NONE)
        .map(|l| l.unwrap())
        .collect();
    assert_eq!(levels.len(), 2);
    assert_eq!(
        (
            levels[1].certificate,
            levels[1].signed_alg,
            levels[1].flags,
            levels[1].alg,
            levels[1].signature
        ),
        (&b"CERT1"[..], 0x0103, 0x0f, 0x0201, &b"BYOLD"[..])
    );
    assert_eq!(levels[0].certificate, b"OLD");
    // One level allowed: the second is an error, and the walk ends.
    let bounded: Vec<_> = lineage
        .levels(&crate::Limits::NONE.with_lineage_nodes(1))
        .collect();
    assert_eq!(bounded.len(), 2);
    assert!(bounded[0].is_ok() && bounded[1].is_err());
    // Bounds that differ between signed and unsigned are read as stated.
    let block = list(&[signer(Some(((24, 30), (28, 30))), &[])]);
    let s = SchemeBlock::new(&block, Scheme::V31, 0, block.len())
        .signers()
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    assert_eq!((s.sdk(), s.signed_sdk()), (Some((28, 30)), Some((24, 30))));
}

#[test]
fn hostile_lengths() {
    // A length past its container ends the list; a negative one too.
    for bad in [0xffff_fff0_u32, 0x8000_0000] {
        let mut block = list(&[signer(None, &[])]);
        block[4..8].copy_from_slice(&bad.to_le_bytes());
        let b = SchemeBlock::new(&block, Scheme::V2, 0, block.len());
        let all: Vec<_> = b.signers().unwrap().collect();
        assert_eq!(all.len(), 1);
        assert!(all[0].is_err());
    }
    // A short signature record is an error of its own.
    let mut s = lp(&{
        let mut sd = list(&[]);
        sd.extend(list(&[]));
        sd.extend(list(&[]));
        sd
    });
    s.extend(list(&[vec![1, 2, 3], alg(0x0103, b"S")]));
    s.extend(lp(b"K"));
    let block = list(&[s]);
    let one = SchemeBlock::new(&block, Scheme::V2, 0, block.len())
        .signers()
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let sigs: Vec<_> = one.signatures().collect();
    assert!(sigs[0].is_err() && sigs[1].is_ok());
    assert!(one.best_signature(Platform::LATEST).is_err());
    // An empty block has no signers list.
    assert!(SchemeBlock::new(&[], Scheme::V2, 0, 0).signers().is_err());
    // A short attribute.
    let block = list(&[signer(None, &[vec![1, 2]])]);
    let s = SchemeBlock::new(&block, Scheme::V2, 0, block.len())
        .signers()
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    assert!(s.attribute(5).is_err());
}

#[test]
fn algorithms_by_release() {
    assert_eq!(content_digest_of(0x0421, Platform::api(27)), None);
    assert_eq!(
        content_digest_of(0x0421, Platform::api(28)),
        Some(ContentDigestKind::VeritySha256)
    );
    assert_eq!(content_digest_of(0x0501, Platform::api(36)), None);
    assert_eq!(
        content_digest_of(0x0501, Platform::api(37)),
        Some(ContentDigestKind::ChunkedSha512)
    );
    assert_eq!(Scheme::of(V31), Some(Scheme::V31));
    assert_eq!(Scheme::V32.id(), V32);
    assert_eq!(Scheme::of(1), None);
    assert_eq!(
        [Scheme::V2, Scheme::V3, Scheme::V31, Scheme::V32].map(Scheme::since),
        [24, 28, 33, 37]
    );
    assert_eq!(
        content_digest_of(0x0103, Platform::api(24)),
        Some(ContentDigestKind::ChunkedSha256)
    );
}

#[test]
fn negative_lengths_are_refused_whatever_room_is_left() {
    // 0x8000_0000 is negative to the platform's `getInt`: refused even
    // when the container claims room for it.
    let data = 0x8000_0000_u32.to_le_bytes();
    assert!(super::lp(&data, 0, usize::MAX, "x").is_err());
    let data = 0x7fff_ffff_u32.to_le_bytes();
    assert!(super::lp(&data, 0, usize::MAX, "x").is_ok());
}
