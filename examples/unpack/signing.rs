//! Signatures: the APK Signing Block (v2, v3, v3.1, v3.2, source stamp),
//! v1 JAR signing, and v4 `.idsig` files.

use std::fmt::Write as _;

use apkscope::{
    Platform, Signing, Zip,
    sign::{
        jar::{JarManifest, android_apk_signed, check_digest, check_signature_file},
        scheme::{Scheme, SchemeBlock},
        v4::V4Signature,
    },
};

use crate::{limits, out::Out};

/// Unpacks the signatures of an APK into `signing.txt` and `certificates/`.
pub fn apk(data: &[u8], zip: &Zip<'_>, out: &mut Out) {
    let mut t = String::new();
    match Signing::find(data) {
        Ok(signing) => block(&signing, &mut t, out),
        Err(e) => {
            let _ = writeln!(t, "APK Signing Block: none ({e})");
        }
    }
    jar(zip, &mut t, out);
    out.text("signing.txt", &t);
}

fn block(signing: &Signing<'_>, t: &mut String, out: &mut Out) {
    let _ = writeln!(t, "APK Signing Block found");
    if let Some(b) = signing.block() {
        if let Some(fault) = b.fault() {
            let _ = writeln!(t, "  fault: {fault:?}");
        }
        for p in b.pairs().take(4096) {
            match p {
                Ok(p) => {
                    let _ = writeln!(t, "  pair {:#010x}: {} bytes", p.id, p.value.len());
                }
                Err(e) => out.error("signing block pair", e),
            }
        }
    }
    for scheme in [Scheme::V2, Scheme::V3, Scheme::V31, Scheme::V32] {
        match signing.scheme(scheme) {
            Ok(Some(b)) => signers(signing, scheme, &b, t, out),
            Ok(None) => {}
            Err(e) => out.error(format_args!("{scheme:?}"), e),
        }
    }
    match signing.stamp() {
        Ok(Some(stamp)) => {
            let _ = writeln!(
                t,
                "source stamp: certificate {} bytes",
                stamp.certificate().len()
            );
            out.file("certificates/stamp.der", stamp.certificate());
        }
        Ok(None) => {}
        Err(e) => out.error("source stamp", e),
    }
}

fn signers(
    signing: &Signing<'_>,
    scheme: Scheme,
    b: &SchemeBlock<'_>,
    t: &mut String,
    out: &mut Out,
) {
    let _ = writeln!(t, "{scheme:?}:");
    let signers = match b.signers() {
        Ok(s) => s,
        Err(e) => return out.error(format_args!("{scheme:?} signers"), e),
    };
    for (i, s) in signers.enumerate() {
        let s = match s {
            Ok(s) => s,
            Err(e) => {
                out.error(format_args!("{scheme:?} signer {i}"), e);
                continue;
            }
        };
        let _ = writeln!(t, "  signer {i}: SDK {:?}", s.sdk());
        for d in s.digests() {
            match d {
                Ok(d) => {
                    let outcome = signing.check(&d, Platform::LATEST);
                    let _ = writeln!(t, "    digest alg {:#06x}: {:?}", d.alg, outcome);
                }
                Err(e) => out.error(format_args!("{scheme:?} signer {i} digest"), e),
            }
        }
        for (c, cert) in s.certificates().enumerate() {
            match cert {
                Ok(cert) => {
                    let _ = writeln!(t, "    certificate {c}: {} bytes", cert.bytes.len());
                    out.file(
                        &format!("certificates/{scheme:?}-signer{i}-{c}.der"),
                        cert.bytes,
                    );
                }
                Err(e) => out.error(format_args!("{scheme:?} signer {i} certificate"), e),
            }
        }
        match s.lineage() {
            Ok(Some(l)) => {
                let _ = writeln!(t, "    lineage version {}", l.version());
                for (n, level) in l.levels(&limits()).enumerate() {
                    match level {
                        Ok(level) => {
                            let _ = writeln!(
                                t,
                                "      level {n}: flags {:#x}, alg {:#06x}",
                                level.flags, level.alg
                            );
                            out.file(
                                &format!("certificates/{scheme:?}-signer{i}-lineage{n}.der"),
                                level.certificate,
                            );
                        }
                        Err(e) => {
                            out.error(format_args!("{scheme:?} lineage"), e);
                            break;
                        }
                    }
                }
            }
            Ok(None) => {}
            Err(e) => out.error(format_args!("{scheme:?} lineage"), e),
        }
    }
}

/// The v1 JAR signature: the manifest's digests checked against the entries,
/// and each signature file against the manifest.
fn jar(zip: &Zip<'_>, t: &mut String, out: &mut Out) {
    let Some(entry) = zip.by_name(b"META-INF/MANIFEST.MF") else {
        let _ = writeln!(t, "v1: no META-INF/MANIFEST.MF");
        return;
    };
    let mut scratch = Vec::new();
    let mf_bytes = match zip.read(&entry, &mut scratch, &limits()) {
        Ok(r) => r.data.to_vec(),
        Err(e) => return out.error("META-INF/MANIFEST.MF", e),
    };
    let mf = match JarManifest::parse(&mf_bytes) {
        Ok(m) => m,
        Err(e) => return out.error("META-INF/MANIFEST.MF", e),
    };
    let _ = writeln!(t, "v1:");
    let (mut matched, mut other) = (0, 0);
    for section in mf.sections() {
        let section = match section {
            Ok(s) => s,
            Err(e) => {
                out.error("MANIFEST.MF section", e);
                continue;
            }
        };
        let name = section.name.to_string();
        let Some(e) = zip.by_name(name.as_bytes()) else {
            let _ = writeln!(t, "  {name}: listed, not in the archive");
            other += 1;
            continue;
        };
        let mut scratch = Vec::new();
        let outcome = zip
            .read(&e, &mut scratch, &limits())
            .map_err(|e| e.to_string())
            .and_then(|r| {
                check_digest(section.attributes(), "-Digest", &r.data).map_err(|e| e.to_string())
            });
        match outcome {
            Ok(apkscope::sign::jar::JarDigestOutcome::Match(_)) => matched += 1,
            o => {
                other += 1;
                let _ = writeln!(t, "  {name}: {o:?}");
            }
        }
    }
    let _ = writeln!(t, "  {matched} entries match their digest, {other} do not");
    for e in zip.entries() {
        let name = e.name_str();
        if !(name.starts_with("META-INF/") && name.ends_with(".SF")) {
            continue;
        }
        let mut scratch = Vec::new();
        let sf_bytes = match zip.read(&e, &mut scratch, &limits()) {
            Ok(r) => r.data.to_vec(),
            Err(err) => {
                out.error(&*name, err);
                continue;
            }
        };
        match JarManifest::parse(&sf_bytes) {
            Ok(sf) => {
                let _ = writeln!(
                    t,
                    "  {name}: {:?}, X-Android-APK-Signed {:?}",
                    check_signature_file(&mf, &sf),
                    android_apk_signed(&sf, Platform::LATEST)
                );
            }
            Err(err) => out.error(&*name, err),
        }
    }
}

/// Unpacks a v4 signature (`.idsig`).
pub fn idsig(data: &[u8], out: &mut Out) {
    let v4 = match V4Signature::parse(data) {
        Ok(v) => v,
        Err(e) => return out.log(format_args!("not a format apkscope reads ({e})")),
    };
    let mut t = String::new();
    let _ = writeln!(
        t,
        "v4 signature version {} (supported {})",
        v4.version(),
        v4.is_version_supported()
    );
    let _ = writeln!(t, "hashing info {:?}", v4.hashing_info());
    let _ = writeln!(t, "signing info {:?}", v4.signing_info());
    out.text("signing.txt", &t);
}
