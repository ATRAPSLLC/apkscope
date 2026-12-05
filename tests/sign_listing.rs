//! The signature readers against `apksigner verify --verbose --print-certs`
//! on every archive of `tests/samples/sign/` (and the APKs named by
//! `APKSCOPE_REAL_APK`, when set): the schemes present, every declared
//! content digest equal to the computed one, every certificate and public
//! key the listing names among the parsed ones, the JAR manifest verified
//! by its signature files and its entries by the manifest, and the v4
//! file's root hash and APK digest.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items
)]

use std::path::{Path, PathBuf};

use apkscope::{
    Limits, Platform, Signing, Zip,
    sign::{
        DigestOutcome, Scheme, V4Signature,
        digest::fs_verity_root,
        jar::{self, JarDigestOutcome, JarManifest, SignatureFileOutcome},
    },
};
use sha2::{Digest as _, Sha256};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn archives() -> Vec<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/samples/sign");
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "apk"))
        .collect();
    out.sort();
    out
}

/// Values after `key: ` on every listing line containing `key`.
fn values(listing: &str, key: &str) -> Vec<String> {
    listing
        .lines()
        .filter_map(|l| {
            l.split_once(&format!("{key}: "))
                .map(|(_, v)| v.trim().to_owned())
        })
        .collect()
}

/// Checks one archive; returns the facts compared.
fn check(path: &Path) -> usize {
    let name = path.display().to_string();
    let data = std::fs::read(path).unwrap();
    let listing =
        std::fs::read_to_string(format!("{}.apksigner.txt", path.display())).unwrap_or_default();
    let signing = Signing::find(&data).unwrap();
    let mut facts = 0;
    let mut certs = Vec::new();
    let mut keys = Vec::new();
    for (scheme, label) in [
        (Scheme::V2, "v2 scheme"),
        (Scheme::V3, "v3 scheme"),
        (Scheme::V31, "v3.1 scheme"),
    ] {
        let block = signing.scheme(scheme).unwrap();
        let listed = listing.contains(&format!(
            "Verified using {label} (APK Signature Scheme {}): true",
            &label[..label.len() - 7]
        ));
        // apksigner reports only the schemes it verified for the minimum
        // SDK, so a listed scheme is present; a present one may go unlisted.
        if listed {
            assert!(block.is_some(), "{name} {label}");
        }
        let Some(block) = block else { continue };
        for signer in block.signers().unwrap() {
            let signer = signer.unwrap();
            for d in signer.digests() {
                let d = d.unwrap();
                assert_eq!(
                    signing.check(&d, Platform::LATEST),
                    Some(DigestOutcome::Match),
                    "{name} {label} {:#x}",
                    d.alg
                );
                facts += 1;
            }
            for c in signer.certificates() {
                certs.push(hex(&Sha256::digest(c.unwrap().bytes)));
            }
            keys.push(hex(&Sha256::digest(signer.public_key())));
            assert!(
                signer.best_signature(Platform::LATEST).unwrap().is_some(),
                "{name}"
            );
            if let Some(lineage) = signer.lineage().unwrap() {
                let levels: Vec<_> = lineage.levels(&Limits::NONE).map(|l| l.unwrap()).collect();
                assert_eq!(
                    levels.last().unwrap().certificate,
                    signer.certificates().next().unwrap().unwrap().bytes,
                    "{name}"
                );
                for l in &levels {
                    certs.push(hex(&Sha256::digest(l.certificate)));
                }
                facts += levels.len();
            }
        }
    }
    if let Some(stamp) = signing.stamp().unwrap() {
        certs.push(hex(&Sha256::digest(stamp.certificate())));
        assert!(stamp.schemes().count() >= 2, "{name}");
        // Each signed scheme has a signature the newest release verifies.
        for scheme in stamp.schemes() {
            let scheme = scheme.unwrap();
            assert!(
                scheme.signatures.best(Platform::LATEST).unwrap().is_some(),
                "{name}: stamp scheme {}",
                scheme.id
            );
        }
        // The archive's stamp-cert-sha256 entry holds the certificate's digest.
        let zip = Zip::parse(&data, &Limits::NONE).unwrap();
        let e = zip.by_name(b"stamp-cert-sha256").unwrap();
        let mut scratch = Vec::new();
        let read = zip.read(&e, &mut scratch, &Limits::NONE).unwrap();
        assert_eq!(
            &*read.data,
            &Sha256::digest(stamp.certificate())[..],
            "{name}"
        );
        facts += 1;
    }
    // Certificates of JAR signing alone sit in PKCS#7 blocks, which this
    // crate hands out unparsed; with a signing block every listed one is
    // parsed.
    if signing.block().is_some() {
        for listed in values(&listing, "certificate SHA-256 digest") {
            assert!(
                certs.contains(&listed),
                "{name}: certificate {listed} not parsed"
            );
            facts += 1;
        }
        // A stamp's public key sits in its certificate, not in the block.
        for line in listing.lines().filter(|l| !l.starts_with("Source Stamp")) {
            if let Some((_, key)) = line.split_once("public key SHA-256 digest: ") {
                assert!(
                    keys.contains(&key.trim().to_owned()),
                    "{name}: key {key} not parsed"
                );
                facts += 1;
            }
        }
    }
    // JAR signing.
    let zip = Zip::parse(&data, &Limits::NONE).unwrap();
    if let Some(mf) = zip.by_name(jar::MANIFEST.as_bytes()) {
        let mut scratch = Vec::new();
        let manifest_bytes = zip
            .read(&mf, &mut scratch, &Limits::NONE)
            .unwrap()
            .data
            .to_vec();
        let manifest = JarManifest::parse(&manifest_bytes).unwrap();
        let mut signers = 0;
        for e in zip.entries() {
            if let Some(base) = jar::signature_block_base(e.name()) {
                let sf_name = [base, b".SF"].concat();
                let sf_entry = zip.by_name(&sf_name).unwrap();
                let mut s2 = Vec::new();
                let sf_bytes = zip
                    .read(&sf_entry, &mut s2, &Limits::NONE)
                    .unwrap()
                    .data
                    .to_vec();
                let sf = JarManifest::parse(&sf_bytes).unwrap();
                assert_eq!(
                    jar::check_signature_file(&manifest, &sf).unwrap(),
                    SignatureFileOutcome::ManifestMatch,
                    "{name}"
                );
                // What the signature file claims is present.
                if let Some(id) = jar::android_apk_signed(&sf, Platform::LATEST).unwrap() {
                    let scheme = if id == 2 { Scheme::V2 } else { Scheme::V3 };
                    assert!(signing.scheme(scheme).unwrap().is_some(), "{name}");
                }
                signers += 1;
                facts += 1;
            }
        }
        if listing.contains("Verified using v1 scheme (JAR signing): true") {
            assert!(signers >= 1, "{name}");
        }
        for section in manifest.sections() {
            let section = section.unwrap();
            let mut entry_name = Vec::new();
            for piece in section.name.segments() {
                entry_name.extend_from_slice(piece);
            }
            let e = zip.by_name(&entry_name).unwrap();
            let mut s3 = Vec::new();
            let entry = zip.read(&e, &mut s3, &Limits::NONE).unwrap().data.to_vec();
            assert!(
                matches!(
                    jar::check_digest(section.attributes(), "-Digest", &entry).unwrap(),
                    JarDigestOutcome::Match(_)
                ),
                "{name}"
            );
            facts += 1;
        }
    }
    // v4.
    let idsig = format!("{}.idsig", path.display());
    if let Ok(sig) = std::fs::read(&idsig) {
        let v4 = V4Signature::parse(&sig).unwrap();
        assert!(v4.is_version_supported());
        let h = v4.hashing_info().unwrap().unwrap();
        assert_eq!(
            h.root_hash,
            fs_verity_root(&data, h.salt).unwrap(),
            "{name} v4 root"
        );
        let info = v4.signing_info().unwrap().unwrap();
        let mut declared = Vec::new();
        for s in [Scheme::V3, Scheme::V2] {
            if let Some(b) = signing.scheme(s).unwrap() {
                for signer in b.signers().unwrap() {
                    for d in signer.unwrap().digests() {
                        declared.push(d.unwrap().bytes.to_vec());
                    }
                }
            }
        }
        assert!(
            declared.iter().any(|d| d == info.apk_digest),
            "{name} v4 apk digest"
        );
        assert!(
            certs.contains(&hex(&Sha256::digest(info.certificate))),
            "{name} v4 certificate"
        );
        facts += 3;
    }
    facts
}

#[test]
fn fixtures_equal_apksigner() {
    let all = archives();
    assert_eq!(all.len(), 9, "{all:?}");
    for a in &all {
        let n = check(a);
        assert!(n >= 3, "{}: {n}", a.display());
    }
}

#[test]
#[ignore = "reads APKSCOPE_REAL_APK"]
fn real_archive_equals_apksigner() {
    let Ok(path) = std::env::var("APKSCOPE_REAL_APK") else {
        return;
    };
    println!("{path}: {} facts equal", check(Path::new(&path)));
}
