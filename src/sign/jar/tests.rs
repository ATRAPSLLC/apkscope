use sha2::Sha256;

use super::*;

/// Base64 of `bytes` (test-side encoder).
fn b64(bytes: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

const MANIFEST_TEXT: &str = "Manifest-Version: 1.0\r\nCreated-By: test\r\n\r\nName: classes.dex\r\nSHA-256-Digest: AAAA\r\n\r\nName: res/a very long name th\r\n at continues.xml\r\nSHA-256-Digest: BBBB\r\n\r\n";

#[test]
fn manifest_sections_and_values() {
    let m = JarManifest::parse(MANIFEST_TEXT.as_bytes()).unwrap();
    assert_eq!(
        m.main_end(),
        "Manifest-Version: 1.0\r\nCreated-By: test\r\n\r\n".len()
    );
    let main: Vec<_> = m.main_attributes().map(|a| a.unwrap()).collect();
    assert_eq!(main.len(), 2);
    assert_eq!(main[1].value.to_string(), "test");
    assert_eq!(
        m.main_attribute("created-by").unwrap().unwrap().to_string(),
        "test"
    );
    let sections: Vec<_> = m.sections().map(|s| s.unwrap()).collect();
    assert_eq!(sections.len(), 2);
    assert_eq!(
        sections[1].name.to_string(),
        "res/a very long name that continues.xml"
    );
    assert!(
        sections[1]
            .name
            .eq_bytes(b"res/a very long name that continues.xml")
    );
    assert_eq!(sections[1].name.segments().count(), 2);
    assert_eq!(
        sections[0].bytes(),
        b"Name: classes.dex\r\nSHA-256-Digest: AAAA\r\n\r\n"
    );
    assert_eq!(
        sections[0]
            .attribute("SHA-256-Digest")
            .unwrap()
            .unwrap()
            .to_string(),
        "AAAA"
    );
    assert_eq!(
        m.section(b"classes.dex").unwrap().unwrap().start,
        sections[0].start
    );
}

#[test]
fn reader_rules() {
    // A last line without a line break is not stored.
    let m = JarManifest::parse(b"A: 1\nB: 2").unwrap();
    assert_eq!(m.main_attributes().count(), 1);
    // LF and CR line breaks; a blank line ends the main section.
    let m = JarManifest::parse(b"A: 1\rB: 2\n\nName: x\n").unwrap();
    assert_eq!(m.main_attributes().count(), 2);
    assert_eq!(m.sections().count(), 1);
    // Errors: NUL, no space after the colon, a bad name, an unnamed section.
    assert!(JarManifest::parse(b"A: 1\0\n").is_err());
    assert!(JarManifest::parse(b"A:1\n").is_err());
    assert!(JarManifest::parse(b"A.B: 1\n").is_err());
    assert!(JarManifest::parse(format!("{}: 1\n", "a".repeat(71)).as_bytes()).is_err());
    let m = JarManifest::parse(b"A: 1\n\nB: 2\n").unwrap();
    assert!(m.sections().next().unwrap().is_err());
    // Text without a colon after the main section ends the walk.
    let m = JarManifest::parse(b"A: 1\n\njunk").unwrap();
    assert_eq!(m.sections().count(), 0);
}

#[test]
fn values_decode_across_lines() {
    // "é" (C3 A9) split by a continuation.
    let m = JarManifest::parse(b"A: caf\xc3\n \xa9!\n").unwrap();
    assert_eq!(
        m.main_attribute("A").unwrap().unwrap().to_string(),
        "caf\u{e9}!"
    );
    let m = JarManifest::parse(b"A: x\xffy\xe2\x82\n").unwrap();
    assert_eq!(
        m.main_attribute("A").unwrap().unwrap().to_string(),
        "x\u{fffd}y\u{fffd}"
    );
}

fn sf_for(
    manifest: &str,
    whole: Option<&str>,
    main: Option<&str>,
    sections: &[(&str, String)],
) -> String {
    let mut sf = String::from("Signature-Version: 1.0\r\n");
    if let Some(w) = whole {
        sf += &format!("SHA-256-Digest-Manifest: {w}\r\n");
    }
    if let Some(m) = main {
        sf += &format!("SHA-256-Digest-Manifest-Main-Attributes: {m}\r\n");
    }
    sf += "\r\n";
    for (name, d) in sections {
        sf += &format!("Name: {name}\r\nSHA-256-Digest: {d}\r\n\r\n");
    }
    let _ = manifest;
    sf
}

#[test]
fn signature_files_check_the_manifest() {
    let m = JarManifest::parse(MANIFEST_TEXT.as_bytes()).unwrap();
    let whole = b64(&Sha256::digest(MANIFEST_TEXT.as_bytes()));
    let main = b64(&Sha256::digest(&MANIFEST_TEXT.as_bytes()[..m.main_end()]));
    let sec = |name: &str| {
        b64(&Sha256::digest(
            m.section(name.as_bytes()).unwrap().unwrap().bytes(),
        ))
    };
    let check =
        |sf: &str| check_signature_file(&m, &JarManifest::parse(sf.as_bytes()).unwrap()).unwrap();
    assert_eq!(
        check(&sf_for(MANIFEST_TEXT, Some(&whole), Some(&main), &[])),
        SignatureFileOutcome::ManifestMatch
    );
    assert_eq!(
        check(&sf_for(MANIFEST_TEXT, Some(&whole), Some("AAAA"), &[])),
        SignatureFileOutcome::MainAttributesMismatch
    );
    // The whole digest wrong: each section is checked.
    let both = [
        ("classes.dex", sec("classes.dex")),
        (
            "res/a very long name that continues.xml",
            sec("res/a very long name that continues.xml"),
        ),
    ];
    assert_eq!(
        check(&sf_for(MANIFEST_TEXT, Some("AAAA"), None, &both)),
        SignatureFileOutcome::SectionsMatch
    );
    let wrong = [("classes.dex", "AAAA".to_string())];
    assert!(matches!(
        check(&sf_for(MANIFEST_TEXT, None, None, &wrong)),
        SignatureFileOutcome::SectionMismatch { .. }
    ));
    // A section without a digest fails as a wrong digest does.
    let undigested = "Signature-Version: 1.0\r\n\r\nName: classes.dex\r\nX: y\r\n\r\n";
    assert!(matches!(
        check(undigested),
        SignatureFileOutcome::SectionMismatch { .. }
    ));
    let missing = [("nope", "AAAA".to_string())];
    assert_eq!(
        check(&sf_for(MANIFEST_TEXT, None, None, &missing)),
        SignatureFileOutcome::SectionMissing
    );
    assert_eq!(
        check("Created-By: x\r\n\r\n"),
        SignatureFileOutcome::Unversioned
    );
}

#[test]
fn entry_digests_take_the_strongest_present() {
    let data = b"dex bytes";
    let text = format!(
        "M: 1\r\n\r\nName: a\r\nSHA1-Digest: AAAA\r\nSHA-256-Digest: {}\r\n\r\n",
        b64(&Sha256::digest(data))
    );
    let m = JarManifest::parse(text.as_bytes()).unwrap();
    let s = m.section(b"a").unwrap().unwrap();
    assert_eq!(
        check_digest(s.attributes(), "-Digest", data).unwrap(),
        JarDigestOutcome::Match(JarDigest::Sha256)
    );
    assert_eq!(
        check_digest(s.attributes(), "-Digest", b"other").unwrap(),
        JarDigestOutcome::Mismatch(JarDigest::Sha256)
    );
    assert_eq!(
        check_digest(s.attributes(), "-Nope", data).unwrap(),
        JarDigestOutcome::Absent
    );
}

#[test]
fn apk_signed_ids_and_block_names() {
    let id = |v: &str| {
        let text = format!("Signature-Version: 1.0\r\nX-Android-APK-Signed: {v}\r\n\r\n");
        android_apk_signed(
            &JarManifest::parse(text.as_bytes()).unwrap(),
            Platform::LATEST,
        )
        .unwrap()
    };
    assert_eq!(id("2"), Some(2));
    assert_eq!(id("1, 3"), Some(3));
    assert_eq!(id("x,, +2"), Some(2));
    assert_eq!(id("0003"), Some(3));
    assert_eq!(id("2 2"), None);
    assert_eq!(id("4, 99999999999"), None);
    assert_eq!(
        android_apk_signed(&JarManifest::parse(b"A: 1\n").unwrap(), Platform::LATEST).unwrap(),
        None
    );
    // Before Android 9 a v3 claim is not read.
    let sf = JarManifest::parse(b"Signature-Version: 1.0\r\nX-Android-APK-Signed: 3, 2\r\n\r\n")
        .unwrap();
    assert_eq!(android_apk_signed(&sf, Platform::api(27)).unwrap(), Some(2));
    assert_eq!(android_apk_signed(&sf, Platform::api(28)).unwrap(), Some(3));
    assert_eq!(
        signature_block_base(b"META-INF/CERT.RSA"),
        Some(&b"META-INF/CERT"[..])
    );
    assert_eq!(signature_block_base(b"META-INF/x/CERT.RSA"), None);
    assert_eq!(signature_block_base(b"META-INF/CERT.SF"), None);
    assert_eq!(signature_block_base(b"CERT.EC"), None);
}
