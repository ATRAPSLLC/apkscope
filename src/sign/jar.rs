//! JAR signing (v1): `META-INF/MANIFEST.MF`, the signature files (`.SF`)
//! and their signature blocks (`.RSA`, `.DSA`, `.EC`), read as the
//! platform's `StrictJarFile` reads them.
//!
//! A manifest and a signature file share one format: sections of `Name: value`
//! lines separated by a blank line, the first section being the main one.
//! A name runs to `: `; a line starting with one space continues the value
//! before it; a line ends with CR, LF or CR LF; a NUL byte fails the file.
//! An attribute whose line has no line break after it is not stored. Every
//! section after the main one starts with its `Name` attribute.
//!
//! A signature file verifies the manifest: `<alg>-Digest-Manifest` covers
//! the whole manifest, `<alg>-Digest-Manifest-Main-Attributes` its main
//! section, and each of its own sections' `<alg>-Digest` the manifest's
//! section of that name (its bytes up to the next section). The manifest's
//! sections give each entry's `<alg>-Digest` of its data. `<alg>` is the
//! first present of `SHA-512`, `SHA-384`, `SHA-256` and `SHA1`; digests are
//! Base64.
//!
//! Source: `frameworks/base/core/java/android/util/jar/StrictJarManifestReader.java`,
//! `StrictJarVerifier.java` (`verifyCertificate`, `verify`, `initEntry`,
//! `verifyMessageDigest`, `MAX_JAR_SIGNERS`) and `StrictJarFile.java` at
//! `android-14.0.0_r1`; the reader is the same from `android-7.0.0_r1`, the
//! v3 claim is read from `android-9.0.0_r1`, the signer limit from 14.

use core::{
    fmt::{self, Write as _},
    iter::FusedIterator,
};

use sha1::Sha1;
use sha2::{Digest as _, Sha256, Sha384, Sha512};

use crate::{
    base64,
    error::{Error, Result},
    platform::Platform,
    sign::digest::Digest,
};

/// The manifest's name.
pub const MANIFEST: &str = "META-INF/MANIFEST.MF";

/// The attribute of a signature file naming the APK signature schemes the
/// signer also used (`X-Android-APK-Signed`).
pub const ANDROID_APK_SIGNED: &str = "X-Android-APK-Signed";

/// The most JAR signers the platform takes, from Android 14
/// (`MAX_JAR_SIGNERS`).
pub const MAX_JAR_SIGNERS: usize = 10;

/// The longest attribute name (`Attributes.Name`).
const MAX_NAME: usize = 70;

/// A digest algorithm of JAR signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JarDigest {
    /// `SHA-512`.
    Sha512,
    /// `SHA-384`.
    Sha384,
    /// `SHA-256`.
    Sha256,
    /// `SHA1`.
    Sha1,
}

impl JarDigest {
    /// The algorithms in the platform's order of preference
    /// (`DIGEST_ALGORITHMS`).
    pub const ALL: [JarDigest; 4] = [
        JarDigest::Sha512,
        JarDigest::Sha384,
        JarDigest::Sha256,
        JarDigest::Sha1,
    ];

    /// Returns the name attributes start with.
    pub fn name(self) -> &'static str {
        match self {
            JarDigest::Sha512 => "SHA-512",
            JarDigest::Sha384 => "SHA-384",
            JarDigest::Sha256 => "SHA-256",
            JarDigest::Sha1 => "SHA1",
        }
    }

    /// Returns the digest of `data`.
    pub fn compute(self, data: &[u8]) -> Digest {
        match self {
            JarDigest::Sha512 => Digest::of(&Sha512::digest(data)),
            JarDigest::Sha384 => Digest::of(&Sha384::digest(data)),
            JarDigest::Sha256 => Digest::of(&Sha256::digest(data)),
            JarDigest::Sha1 => Digest::of(&Sha1::digest(data)),
        }
    }
}

/// A value: the bytes of its lines, joined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JarValue<'a> {
    /// The file.
    buf: &'a [u8],
    /// Offset of the value.
    start: usize,
    /// Offset where reading it stopped.
    stop: usize,
}

impl<'a> JarValue<'a> {
    /// Returns the offset of the value.
    pub fn offset(&self) -> usize {
        self.start
    }

    /// Returns the value's pieces, one per line, in order.
    pub fn segments(&self) -> impl Iterator<Item = &'a [u8]> + use<'a> {
        let buf = self.buf;
        let stop = self.stop;
        let mut pos = self.start;
        let mut mark = pos;
        let mut last = pos;
        let mut breaks = 0_u32;
        let mut last_cr = false;
        let mut done = false;
        core::iter::from_fn(move || {
            if done {
                return None;
            }
            while pos < stop {
                let next = buf.get(pos).copied().unwrap_or(0);
                pos = pos.saturating_add(1);
                match next {
                    b'\n' => {
                        if last_cr {
                            last_cr = false;
                        } else {
                            breaks = breaks.saturating_add(1);
                        }
                        continue;
                    }
                    b'\r' => {
                        last_cr = true;
                        breaks = breaks.saturating_add(1);
                        continue;
                    }
                    b' ' if breaks == 1 => {
                        let piece = buf.get(mark..last).unwrap_or(&[]);
                        mark = pos;
                        breaks = 0;
                        return Some(piece);
                    }
                    _ => {}
                }
                last = pos;
            }
            done = true;
            Some(buf.get(mark..last).unwrap_or(&[]))
        })
    }

    /// Returns whether the value's bytes equal `other`.
    pub fn eq_bytes(&self, other: &[u8]) -> bool {
        let mut rest = other;
        for piece in self.segments() {
            match rest.strip_prefix(piece) {
                Some(r) => rest = r,
                None => return false,
            }
        }
        rest.is_empty()
    }

    /// Returns the value decoded as Base64 into `out`, `None` where the
    /// platform's decoder throws or it does not fit.
    pub fn decode_base64(&self, out: &mut [u8; 64]) -> Option<usize> {
        // A digest's Base64 text fits in 100 bytes; longer is no digest.
        let mut text = [0_u8; 100];
        let mut len = 0_usize;
        for piece in self.segments() {
            let end = len.checked_add(piece.len())?;
            text.get_mut(len..end)?.copy_from_slice(piece);
            len = end;
        }
        base64::decode(text.get(..len)?, out)
    }
}

impl fmt::Display for JarValue<'_> {
    /// Writes the value as UTF-8 text, an invalid sequence as U+FFFD; a
    /// character split across lines is joined first, as the platform
    /// joins the bytes before decoding.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut cur = [0_u8; 4];
        let mut n = 0_usize;
        for &b in self.segments().flat_map(|p| p.iter()) {
            if let Some(slot) = cur.get_mut(n) {
                *slot = b;
                n = n.saturating_add(1);
            }
            loop {
                let head = cur.get(..n).unwrap_or(&[]);
                match core::str::from_utf8(head) {
                    Ok(text) => {
                        f.write_str(text)?;
                        n = 0;
                        break;
                    }
                    Err(e) => {
                        let valid = e.valid_up_to();
                        f.write_str(
                            core::str::from_utf8(head.get(..valid).unwrap_or(&[])).unwrap_or(""),
                        )?;
                        let Some(bad) = e.error_len() else {
                            cur.copy_within(valid..n, 0);
                            n = n.saturating_sub(valid);
                            break;
                        };
                        f.write_char(char::REPLACEMENT_CHARACTER)?;
                        let used = valid.saturating_add(bad);
                        cur.copy_within(used..n, 0);
                        n = n.saturating_sub(used);
                    }
                }
            }
        }
        if n > 0 {
            f.write_char(char::REPLACEMENT_CHARACTER)?;
        }
        Ok(())
    }
}

/// An attribute: its name (ASCII) and value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JarAttribute<'a> {
    /// Offset of the name.
    pub offset: usize,
    /// The name.
    pub name: &'a [u8],
    /// The value.
    pub value: JarValue<'a>,
}

impl JarAttribute<'_> {
    /// Returns whether the name is `name`, ignoring ASCII case
    /// (`Attributes.Name.equals`).
    pub fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name.as_bytes())
    }
}

/// The header reader (`StrictJarManifestReader`).
#[derive(Debug, Clone)]
struct Reader<'a> {
    /// The file.
    buf: &'a [u8],
    /// The read position.
    pos: usize,
    /// Line breaks since the last value byte.
    breaks: u32,
}

/// What [`Reader::header`] read.
enum Header<'a> {
    /// An attribute that ends with a line break, stored.
    Stored(JarAttribute<'a>),
    /// The end of the section (or of the file).
    End,
}

impl<'a> Reader<'a> {
    /// Reads one attribute (`readHeader`).
    fn header(&mut self) -> Result<Header<'a>> {
        if self.breaks > 1 {
            self.breaks = 0;
            return Ok(Header::End);
        }
        let name = self.name()?;
        self.breaks = 0;
        let value = self.value()?;
        if self.breaks == 0 {
            return Ok(Header::End);
        }
        match name {
            Some((offset, name)) => Ok(Header::Stored(JarAttribute {
                offset,
                name,
                value,
            })),
            None => Ok(Header::End),
        }
    }

    /// Reads a name up to `: ` (`readName`); `None` when no `:` follows.
    fn name(&mut self) -> Result<Option<(usize, &'a [u8])>> {
        let mark = self.pos;
        while let Some(&c) = self.buf.get(self.pos) {
            self.pos = self.pos.saturating_add(1);
            if c != b':' {
                continue;
            }
            let name = self
                .buf
                .get(mark..self.pos.saturating_sub(1))
                .unwrap_or(&[]);
            let space = self.buf.get(self.pos).copied();
            self.pos = self.pos.saturating_add(1);
            if space != Some(b' ') {
                return Err(Error::Malformed {
                    what: "jar attribute without a space after its name",
                    offset: mark,
                });
            }
            let valid = !name.is_empty()
                && name.len() <= MAX_NAME
                && name
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_');
            if !valid {
                return Err(Error::Malformed {
                    what: "jar attribute name",
                    offset: mark,
                });
            }
            return Ok(Some((mark, name)));
        }
        Ok(None)
    }

    /// Reads a value (`readValue`).
    fn value(&mut self) -> Result<JarValue<'a>> {
        let start = self.pos;
        let mut last_cr = false;
        while let Some(&next) = self.buf.get(self.pos) {
            self.pos = self.pos.saturating_add(1);
            match next {
                0 => {
                    return Err(Error::Malformed {
                        what: "jar value with a NUL byte",
                        offset: self.pos.saturating_sub(1),
                    });
                }
                b'\n' => {
                    if last_cr {
                        last_cr = false;
                    } else {
                        self.breaks = self.breaks.saturating_add(1);
                    }
                    continue;
                }
                b'\r' => {
                    last_cr = true;
                    self.breaks = self.breaks.saturating_add(1);
                    continue;
                }
                b' ' if self.breaks == 1 => {
                    self.breaks = 0;
                    continue;
                }
                _ => {}
            }
            if self.breaks >= 1 {
                self.pos = self.pos.saturating_sub(1);
                break;
            }
        }
        Ok(JarValue {
            buf: self.buf,
            start,
            stop: self.pos,
        })
    }
}

/// A manifest or signature file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JarManifest<'a> {
    /// The file.
    buf: &'a [u8],
    /// The end of the main section.
    main_end: usize,
}

impl<'a> JarManifest<'a> {
    /// Reads the main section of `buf`.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] where the platform's reader fails.
    pub fn parse(buf: &'a [u8]) -> Result<Self> {
        let mut r = Reader {
            buf,
            pos: 0,
            breaks: 0,
        };
        while let Header::Stored(_) = r.header()? {}
        Ok(JarManifest {
            buf,
            main_end: r.pos,
        })
    }

    /// Returns the file's bytes.
    pub fn bytes(&self) -> &'a [u8] {
        self.buf
    }

    /// Returns the end of the main section.
    pub fn main_end(&self) -> usize {
        self.main_end
    }

    /// Returns the main section's attributes.
    pub fn main_attributes(&self) -> Attributes<'a> {
        Attributes {
            reader: Reader {
                buf: self.buf,
                pos: 0,
                breaks: 0,
            },
            done: false,
        }
    }

    /// Returns the value of the main section's attribute `name` (the last
    /// one wins, as in `Attributes.put`).
    ///
    /// # Errors
    ///
    /// The reader's errors.
    pub fn main_attribute(&self, name: &str) -> Result<Option<JarValue<'a>>> {
        last_of(self.main_attributes(), name)
    }

    /// Returns the sections after the main one.
    pub fn sections(&self) -> Sections<'a> {
        Sections {
            reader: Reader {
                buf: self.buf,
                pos: self.main_end,
                breaks: 0,
            },
            done: false,
        }
    }

    /// Returns the first section named `name`.
    ///
    /// # Errors
    ///
    /// The reader's errors before it.
    pub fn section(&self, name: &[u8]) -> Result<Option<JarSection<'a>>> {
        for s in self.sections() {
            let s = s?;
            if s.name.eq_bytes(name) {
                return Ok(Some(s));
            }
        }
        Ok(None)
    }
}

/// Returns the value of the last attribute named `name` of `attrs`.
fn last_of<'a>(
    attrs: impl Iterator<Item = Result<JarAttribute<'a>>>,
    name: &str,
) -> Result<Option<JarValue<'a>>> {
    let mut found = None;
    for a in attrs {
        let a = a?;
        if a.is(name) {
            found = Some(a.value);
        }
    }
    Ok(found)
}

/// The attributes of one section. Stream: an error ends it.
#[derive(Debug, Clone)]
pub struct Attributes<'a> {
    /// The reader at the next attribute.
    reader: Reader<'a>,
    /// Whether the section has ended.
    done: bool,
}

impl<'a> Iterator for Attributes<'a> {
    type Item = Result<JarAttribute<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        match self.reader.header() {
            Ok(Header::Stored(a)) => Some(Ok(a)),
            Ok(Header::End) => {
                self.done = true;
                None
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

impl FusedIterator for Attributes<'_> {}

/// A section after the main one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JarSection<'a> {
    /// The file.
    buf: &'a [u8],
    /// Offset of the section.
    pub start: usize,
    /// Its end: where the next one starts.
    pub end: usize,
    /// Its name.
    pub name: JarValue<'a>,
}

impl<'a> JarSection<'a> {
    /// Returns the section's bytes (`Chunk`).
    pub fn bytes(&self) -> &'a [u8] {
        self.buf.get(self.start..self.end).unwrap_or(&[])
    }

    /// Returns the attributes after the name.
    pub fn attributes(&self) -> Attributes<'a> {
        let mut reader = Reader {
            buf: self.buf,
            pos: self.start,
            breaks: 0,
        };
        // The name, read when the section was found, comes first.
        let named = matches!(reader.header(), Ok(Header::Stored(_)));
        Attributes {
            reader,
            done: !named,
        }
    }

    /// Returns the value of attribute `name` (the last one wins).
    ///
    /// # Errors
    ///
    /// The reader's errors.
    pub fn attribute(&self, name: &str) -> Result<Option<JarValue<'a>>> {
        last_of(self.attributes(), name)
    }
}

/// The sections of a file after the main one. Stream: an error ends it.
#[derive(Debug, Clone)]
pub struct Sections<'a> {
    /// The reader at the next section.
    reader: Reader<'a>,
    /// Whether the walk has ended.
    done: bool,
}

impl<'a> Iterator for Sections<'a> {
    type Item = Result<JarSection<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let start = self.reader.pos;
        let first = match self.reader.header() {
            Ok(Header::Stored(a)) => a,
            Ok(Header::End) => {
                self.done = true;
                return None;
            }
            Err(e) => {
                self.done = true;
                return Some(Err(e));
            }
        };
        if !first.is("Name") {
            self.done = true;
            return Some(Err(Error::Malformed {
                what: "jar section not starting with its name",
                offset: first.offset,
            }));
        }
        loop {
            match self.reader.header() {
                Ok(Header::Stored(_)) => {}
                Ok(Header::End) => break,
                Err(e) => {
                    self.done = true;
                    return Some(Err(e));
                }
            }
        }
        Some(Ok(JarSection {
            buf: self.reader.buf,
            start,
            end: self.reader.pos,
            name: first.value,
        }))
    }
}

impl FusedIterator for Sections<'_> {}

/// How a declared JAR digest compares with the data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JarDigestOutcome {
    /// No digest attribute with the suffix.
    Absent,
    /// The digest of the first present algorithm matches.
    Match(JarDigest),
    /// It does not match, or its Base64 does not decode.
    Mismatch(JarDigest),
}

/// Checks the first present `<alg><suffix>` attribute of `attrs` against
/// `data` (`StrictJarVerifier.verify`).
///
/// # Errors
///
/// The reader's errors.
pub fn check_digest<'a>(
    attrs: impl Iterator<Item = Result<JarAttribute<'a>>> + Clone,
    suffix: &str,
    data: &[u8],
) -> Result<JarDigestOutcome> {
    for alg in JarDigest::ALL {
        let mut found = None;
        for a in attrs.clone() {
            let a = a?;
            let n = a.name;
            let prefix = alg.name().as_bytes();
            if n.len() == prefix.len().saturating_add(suffix.len())
                && n.get(..prefix.len())
                    .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
                && n.get(prefix.len()..)
                    .is_some_and(|s| s.eq_ignore_ascii_case(suffix.as_bytes()))
            {
                found = Some(a.value);
            }
        }
        let Some(value) = found else {
            continue;
        };
        let mut decoded = [0_u8; 64];
        let ok = value
            .decode_base64(&mut decoded)
            .is_some_and(|n| decoded.get(..n) == Some(alg.compute(data).as_bytes()));
        return Ok(if ok {
            JarDigestOutcome::Match(alg)
        } else {
            JarDigestOutcome::Mismatch(alg)
        });
    }
    Ok(JarDigestOutcome::Absent)
}

/// How a signature file verifies the manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureFileOutcome {
    /// No `Signature-Version`: the platform takes the file without checking
    /// its digests.
    Unversioned,
    /// The main section's digest fails.
    MainAttributesMismatch,
    /// The whole manifest's digest matches.
    ManifestMatch,
    /// Every section's digest matches (the whole manifest's does not).
    SectionsMatch,
    /// A section names one the manifest lacks (the platform stops checking
    /// and takes the file).
    SectionMissing,
    /// A section's digest fails.
    SectionMismatch {
        /// Offset of the signature file's section.
        offset: usize,
    },
}

/// Checks signature file `sf` against `manifest` as `verifyCertificate`
/// does (without the signature block's signature, or the stripping
/// check of [`ANDROID_APK_SIGNED`]).
///
/// # Errors
///
/// The reader's errors in either file.
pub fn check_signature_file(
    manifest: &JarManifest<'_>,
    sf: &JarManifest<'_>,
) -> Result<SignatureFileOutcome> {
    if sf.main_attribute("Signature-Version")?.is_none() {
        return Ok(SignatureFileOutcome::Unversioned);
    }
    let signtool = sf
        .main_attribute("Created-By")?
        .is_some_and(|v| contains(&v, b"signtool"));
    let bytes = manifest.bytes();
    if manifest.main_end() > 0 && !signtool {
        let main = bytes.get(..manifest.main_end()).unwrap_or(&[]);
        if let JarDigestOutcome::Mismatch(_) = check_digest(
            sf.main_attributes(),
            "-Digest-Manifest-Main-Attributes",
            main,
        )? {
            return Ok(SignatureFileOutcome::MainAttributesMismatch);
        }
    }
    let whole = if signtool {
        "-Digest"
    } else {
        "-Digest-Manifest"
    };
    if let JarDigestOutcome::Match(_) = check_digest(sf.main_attributes(), whole, bytes)? {
        return Ok(SignatureFileOutcome::ManifestMatch);
    }
    for section in sf.sections() {
        let section = section?;
        let Some(m) = find_section(manifest, &section.name)? else {
            return Ok(SignatureFileOutcome::SectionMissing);
        };
        let mut data = m.bytes();
        if signtool && data.ends_with(b"\n\n") {
            data = data.get(..data.len().saturating_sub(1)).unwrap_or(&[]);
        }
        // An absent digest fails as a wrong one does.
        if !matches!(
            check_digest(section.attributes(), "-Digest", data)?,
            JarDigestOutcome::Match(_)
        ) {
            return Ok(SignatureFileOutcome::SectionMismatch {
                offset: section.start,
            });
        }
    }
    Ok(SignatureFileOutcome::SectionsMatch)
}

/// Returns the manifest's section whose name equals `name`'s bytes.
fn find_section<'a>(
    manifest: &JarManifest<'a>,
    name: &JarValue<'_>,
) -> Result<Option<JarSection<'a>>> {
    for s in manifest.sections() {
        let s = s?;
        if same(&s.name, name) {
            return Ok(Some(s));
        }
    }
    Ok(None)
}

/// Returns whether two values have the same bytes.
fn same(a: &JarValue<'_>, b: &JarValue<'_>) -> bool {
    let mut x = a.segments().flat_map(|p| p.iter());
    let mut y = b.segments().flat_map(|p| p.iter());
    loop {
        match (x.next(), y.next()) {
            (None, None) => return true,
            (Some(p), Some(q)) if p == q => {}
            _ => return false,
        }
    }
}

/// Returns whether a value's bytes contain `needle`.
fn contains(v: &JarValue<'_>, needle: &[u8]) -> bool {
    let total: usize = v.segments().map(<[u8]>::len).fold(0, usize::saturating_add);
    total >= needle.len()
        && (0..=total.saturating_sub(needle.len())).any(|start| {
            v.segments()
                .flat_map(|p| p.iter())
                .skip(start)
                .take(needle.len())
                .eq(needle.iter())
        })
}

/// Returns the APK signature scheme `X-Android-APK-Signed` claims, as
/// release `platform` reads it: the first comma-separated token that `trim`
/// and `Integer.parseInt` read as 2 (v2), or 3 (v3, from Android 9); other
/// tokens are skipped. The platform refuses a JAR signature whose claimed
/// scheme the APK does not carry.
///
/// # Errors
///
/// The reader's errors.
pub fn android_apk_signed(sf: &JarManifest<'_>, platform: Platform) -> Result<Option<u32>> {
    let v3 = platform.at_least(28);
    let Some(v) = sf.main_attribute(ANDROID_APK_SIGNED)? else {
        return Ok(None);
    };
    let mut token = IdToken::default();
    for &b in v.segments().flat_map(|p| p.iter()) {
        if b == b',' {
            if let Some(id) = token.finish().filter(|id| *id == 2 || v3) {
                return Ok(Some(id));
            }
            token = IdToken::default();
        } else {
            token.push(b);
        }
    }
    Ok(token.finish().filter(|id| *id == 2 || v3))
}

/// One token of `X-Android-APK-Signed`, read as `trim()` then
/// `Integer.parseInt` read it: bytes up to `0x20` around it, an optional
/// sign, decimal digits.
#[derive(Debug, Default)]
struct IdToken {
    /// 0: before the number, 1: in it, 2: after it.
    state: u8,
    /// Whether a minus sign came first.
    negative: bool,
    /// Digits read.
    digits: u32,
    /// The magnitude, `None` past `i32`.
    value: Option<i64>,
    /// Whether the token is no number.
    bad: bool,
}

impl IdToken {
    /// Takes one byte.
    fn push(&mut self, b: u8) {
        if self.bad {
            return;
        }
        let blank = b <= b' ';
        match self.state {
            0 if blank => {}
            0 if b == b'-' || b == b'+' => {
                self.negative = b == b'-';
                self.state = 1;
                self.value = Some(0);
            }
            0 | 1 if b.is_ascii_digit() => {
                self.state = 1;
                self.digits = self.digits.saturating_add(1);
                self.value = self
                    .value
                    .unwrap_or(0)
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(i64::from(b.wrapping_sub(b'0'))))
                    .filter(|v| *v <= 1 << 31);
                if self.value.is_none() {
                    self.bad = true;
                }
            }
            1 | 2 if blank => self.state = 2,
            _ => self.bad = true,
        }
    }

    /// Returns 2 or 3 if the token reads as that id.
    fn finish(&self) -> Option<u32> {
        if self.bad || self.digits == 0 {
            return None;
        }
        let v = self.value?;
        let v = if self.negative { v.saturating_neg() } else { v };
        match v {
            2 => Some(2),
            3 => Some(3),
            _ => None,
        }
    }
}

/// Returns whether `name` is a signature block file's name in `META-INF/`
/// (`.RSA`, `.DSA` or `.EC`), and if so the name of its signature file's
/// base (without `.SF`).
pub fn signature_block_base(name: &[u8]) -> Option<&[u8]> {
    let rest = name.strip_prefix(b"META-INF/")?;
    if rest.contains(&b'/') {
        return None;
    }
    [&b".RSA"[..], b".DSA", b".EC"]
        .iter()
        .find_map(|ext| name.strip_suffix(*ext))
}

#[cfg(test)]
mod tests;
