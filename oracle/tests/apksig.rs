//! apkscope's signature readers against `apksig-rs` (a port of AOSP's
//! apksig) and `x509-cert` on every archive of `tests/samples/sign/` (and
//! the APK named by `APKSCOPE_REAL_APK`, when set): every archive verifies;
//! the v2, v3 and v3.1 signers' certificates equal the ones apkscope hands
//! out; every handed-out certificate parses as X.509 and its public key
//! equals the signer's; a byte changed before the signing block fails both
//! verifiers.

use std::path::{Path, PathBuf};

use apksig::apk_verifier::Builder;
use apkscope::{
    Platform, Signing,
    sign::{DigestOutcome, Scheme},
};
use x509_cert::{
    Certificate,
    der::{Decode, Encode},
};

fn archives() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(apkscope_oracle::samples().join("sign"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "apk"))
        .collect();
    if let Ok(real) = std::env::var("APKSCOPE_REAL_APK") {
        out.push(PathBuf::from(real));
    }
    out.sort();
    out
}

/// The minimum SDK the fixture was signed for (from its listing's name).
fn min_sdk(path: &Path) -> i32 {
    match path.file_stem().and_then(|s| s.to_str()) {
        Some("v2" | "v4") => 24,
        Some("v3" | "verity") => 28,
        _ => 21,
    }
}

/// Certificates of one scheme as apkscope reads them.
fn ours(signing: &Signing<'_>, scheme: Scheme) -> Vec<Vec<Vec<u8>>> {
    let Some(block) = signing.scheme(scheme).unwrap() else {
        return Vec::new();
    };
    block
        .signers()
        .unwrap()
        .map(|s| {
            let s = s.unwrap();
            // Every certificate parses; the first's key is the signer's.
            let certs: Vec<Vec<u8>> = s.certificates().map(|c| c.unwrap().bytes.to_vec()).collect();
            let first = Certificate::from_der(&certs[0]).unwrap();
            let spki = first.tbs_certificate().subject_public_key_info().to_der().unwrap();
            assert_eq!(spki, s.public_key());
            for c in &certs {
                Certificate::from_der(c).unwrap();
            }
            certs
        })
        .collect()
}

#[test]
fn apkscope_agrees_with_apksig() {
    let mut compared = 0;
    for path in archives() {
        let ctx = path.display().to_string();
        let data = std::fs::read(&path).unwrap();
        let v4 = std::fs::read(format!("{}.idsig", path.display())).ok();
        let result = Builder::from_file(&path)
            .set_min_checked_platform_version(min_sdk(&path))
            .set_v4_signature_file(v4)
            .build()
            .verify()
            .unwrap();
        assert!(result.is_verified(), "{ctx}");
        let signing = Signing::find(&data).unwrap();
        let v2: Vec<Vec<Vec<u8>>> = result.get_v2_scheme_signers().iter().map(|s| s.get_certificates().to_vec()).collect();
        let v3: Vec<Vec<Vec<u8>>> = result.get_v3_scheme_signers().iter().map(|s| s.get_certificates().to_vec()).collect();
        let v31: Vec<Vec<Vec<u8>>> = result.get_v31_scheme_signers().iter().map(|s| s.get_certificates().to_vec()).collect();
        // apksig reports only the schemes it checks for the minimum SDK.
        for (theirs, scheme) in [(v2, Scheme::V2), (v3, Scheme::V3), (v31, Scheme::V31)] {
            let mine = ours(&signing, scheme);
            if !theirs.is_empty() {
                assert_eq!(mine, theirs, "{ctx} {scheme:?}");
                compared += 1;
            }
        }
        // A changed byte before the block: both see it.
        if let Some(block) = signing.block() {
            let mut bad = data.clone();
            bad[block.offset() / 2] ^= 1;
            let tmp = std::env::temp_dir().join(format!("apkscope-oracle-{}", path.file_name().unwrap().to_string_lossy()));
            std::fs::write(&tmp, &bad).unwrap();
            let theirs = Builder::from_file(&tmp)
                .set_min_checked_platform_version(min_sdk(&path))
                .build()
                .verify()
                .unwrap();
            std::fs::remove_file(&tmp).unwrap();
            assert!(!theirs.is_verified(), "{ctx}");
            let s = Signing::find(&bad).unwrap();
            let mut mismatches = 0;
            for scheme in [Scheme::V2, Scheme::V3, Scheme::V31] {
                if let Some(b) = s.scheme(scheme).unwrap() {
                    for signer in b.signers().unwrap() {
                        for d in signer.unwrap().digests() {
                            let outcome = s.check(&d.unwrap(), Platform::LATEST).unwrap();
                            assert!(matches!(outcome, DigestOutcome::Mismatch { .. }), "{ctx}");
                            mismatches += 1;
                        }
                    }
                }
            }
            assert!(mismatches > 0, "{ctx}");
        }
    }
    assert!(compared >= 9, "{compared}");
}
