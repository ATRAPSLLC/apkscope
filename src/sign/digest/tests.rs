use sha2::{Sha256, Sha512};

use super::*;
use crate::sign::block::MAGIC;

/// An archive of `prefix` bytes (a pattern), a block of `block_size` bytes
/// in all, a central directory of `cd` bytes and the end record.
fn archive(prefix: usize, block_size: usize, cd: usize) -> Vec<u8> {
    let mut d: Vec<u8> = (0..prefix).map(|i| (i * 7 % 251) as u8).collect();
    let size = (block_size - 8) as u64;
    d.extend_from_slice(&size.to_le_bytes());
    d.resize(prefix + block_size - 24, 0x33);
    d.extend_from_slice(&size.to_le_bytes());
    d.extend_from_slice(&MAGIC);
    let cd_at = d.len() as u32;
    d.extend((0..cd).map(|i| (i % 13) as u8));
    d.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    d.extend_from_slice(&[0; 8]);
    d.extend_from_slice(&(cd as u32).to_le_bytes());
    d.extend_from_slice(&cd_at.to_le_bytes());
    d.extend_from_slice(&0_u16.to_le_bytes());
    d
}

/// The contents as one buffer: before the block, the central directory,
/// the end record with the block's offset.
fn contents(d: &[u8], block: &SigningBlock<'_>) -> Vec<u8> {
    let eocd = block.end().eocd_offset;
    let mut c = d[..block.offset()].to_vec();
    c.extend_from_slice(&d[block.cd_offset()..eocd]);
    let mut e = d[eocd..].to_vec();
    e[16..20].copy_from_slice(&(block.offset() as u32).to_le_bytes());
    c.extend(e);
    c
}

/// The chunked digest, computed over each section's chunks naively.
fn naive_chunked<H: sha2::Digest>(d: &[u8], block: &SigningBlock<'_>) -> Vec<u8> {
    let eocd = block.end().eocd_offset;
    let mut e = d[eocd..].to_vec();
    e[16..20].copy_from_slice(&(block.offset() as u32).to_le_bytes());
    let sections = [
        d[..block.offset()].to_vec(),
        d[block.cd_offset()..eocd].to_vec(),
        e,
    ];
    let chunks: Vec<&[u8]> = sections.iter().flat_map(|s| s.chunks(1 << 20)).collect();
    let mut top = vec![0x5a];
    top.extend_from_slice(&(chunks.len() as u32).to_le_bytes());
    for c in &chunks {
        let mut h = H::new();
        h.update([0xa5]);
        h.update((c.len() as u32).to_le_bytes());
        h.update(c);
        top.extend_from_slice(&h.finalize());
    }
    H::digest(&top).to_vec()
}

/// The verity digest, built level by level in memory as `VerityBuilder`
/// builds it.
fn naive_verity(d: &[u8], block: &SigningBlock<'_>) -> Vec<u8> {
    let data = contents(d, block);
    let pages = |input: &[u8]| -> Vec<u8> {
        let mut padded = input.to_vec();
        padded.resize(input.len().div_ceil(4096) * 4096, 0);
        let mut out = Vec::new();
        for page in padded.chunks(4096) {
            let mut h = Sha256::new();
            h.update([0; 8]);
            h.update(page);
            out.extend_from_slice(&h.finalize());
        }
        out
    };
    let mut level = pages(&data);
    while level.len() > 4096 {
        level = pages(&level);
    }
    level.resize(4096, 0);
    let mut h = Sha256::new();
    h.update([0; 8]);
    h.update(&level);
    let mut out = h.finalize().to_vec();
    out.extend_from_slice(&(data.len() as u64).to_le_bytes());
    out
}

#[test]
fn chunked_digests_equal_the_naive_ones() {
    for (prefix, cd) in [
        (100, 50),
        ((1 << 20) - 3, 10),
        ((1 << 20) + 5, (1 << 20) + 1),
        (2 << 20, 0),
    ] {
        let d = archive(prefix, 4096, cd);
        let b = SigningBlock::find(&d).unwrap().unwrap();
        let ours = compute(&d, &b, ContentDigestKind::ChunkedSha256).unwrap();
        assert_eq!(
            ours.as_bytes(),
            naive_chunked::<Sha256>(&d, &b),
            "{prefix} {cd}"
        );
        let ours = compute(&d, &b, ContentDigestKind::ChunkedSha512).unwrap();
        assert_eq!(
            ours.as_bytes(),
            naive_chunked::<Sha512>(&d, &b),
            "{prefix} {cd}"
        );
        assert_eq!(ours.as_bytes().len(), 64);
    }
}

#[test]
fn verity_digest_equals_the_tree() {
    // Contents below one page of digests, exactly 128 pages (one full page
    // of digests), just over it (two levels), and two levels with padding.
    for (prefix, cd) in [
        (4096, 7),
        (8192, 4096 - 22),
        (127 * 4096, 4096 - 22),
        (128 * 4096, 7),
        (300 * 4096, 100),
    ] {
        let d = archive(prefix, 8192, cd);
        let b = SigningBlock::find(&d).unwrap().unwrap();
        let ours = compute(&d, &b, ContentDigestKind::VeritySha256).unwrap();
        assert_eq!(ours.as_bytes(), naive_verity(&d, &b), "{prefix} {cd}");
        assert!(matches!(
            check(
                &d,
                &b,
                ContentDigestKind::VeritySha256,
                &naive_verity(&d, &b)
            ),
            DigestOutcome::Match
        ));
    }
    // Over 128 * 128 pages: three levels.
    let d = archive(128 * 128 * 4096 + 4096, 4096, 3);
    let b = SigningBlock::find(&d).unwrap().unwrap();
    let ours = compute(&d, &b, ContentDigestKind::VeritySha256).unwrap();
    assert_eq!(ours.as_bytes(), naive_verity(&d, &b));
}

#[test]
fn verity_needs_page_aligned_blocks() {
    let d = archive(100, 4096, 7);
    let b = SigningBlock::find(&d).unwrap().unwrap();
    assert!(matches!(
        compute(&d, &b, ContentDigestKind::VeritySha256),
        Err(Error::Malformed { .. })
    ));
    assert!(matches!(
        check(&d, &b, ContentDigestKind::VeritySha256, &[]),
        DigestOutcome::Uncomputable(_)
    ));
    // A changed byte changes the digest.
    let d = archive(4096, 4096, 7);
    let b = SigningBlock::find(&d).unwrap().unwrap();
    let good = compute(&d, &b, ContentDigestKind::ChunkedSha256).unwrap();
    let mut e = d.clone();
    e[10] ^= 1;
    let b2 = SigningBlock::find(&e).unwrap().unwrap();
    assert!(matches!(
        check(&e, &b2, ContentDigestKind::ChunkedSha256, good.as_bytes()),
        DigestOutcome::Mismatch { .. }
    ));
}

#[test]
fn empty_contents_have_a_verity_root() {
    // Nothing before the block and an empty directory: the end record alone
    // (22 bytes) is the contents.
    let d = archive(0, 4096, 0);
    let b = SigningBlock::find(&d).unwrap().unwrap();
    assert_eq!(
        compute(&d, &b, ContentDigestKind::VeritySha256)
            .unwrap()
            .as_bytes(),
        naive_verity(&d, &b)
    );
    let mut tree = Tree::new(0, Salt::of(&[0; 8]).unwrap()).unwrap();
    tree.feed(0, &[]);
    let mut h = Sha256::new();
    h.update([0; 8]);
    h.update([0; 4096]);
    assert_eq!(tree.finish()[..], h.finalize()[..]);
}

#[test]
fn fs_verity_root_takes_its_salt() {
    let data: Vec<u8> = (0..200_000).map(|i| (i % 251) as u8).collect();
    for salt in [&[][..], &[1, 2, 3][..]] {
        let pages = |input: &[u8]| -> Vec<u8> {
            let mut padded = input.to_vec();
            padded.resize(input.len().div_ceil(4096) * 4096, 0);
            padded
                .chunks(4096)
                .flat_map(|p| {
                    let mut h = Sha256::new();
                    h.update(salt);
                    h.update(p);
                    h.finalize().to_vec()
                })
                .collect()
        };
        let mut level = pages(&data);
        while level.len() > 4096 {
            level = pages(&level);
        }
        level.resize(4096, 0);
        let mut h = Sha256::new();
        h.update(salt);
        h.update(&level);
        assert_eq!(fs_verity_root(&data, salt).unwrap()[..], h.finalize()[..]);
    }
    assert!(fs_verity_root(&data, &[0; 33]).is_err());
}
