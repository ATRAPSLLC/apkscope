//! A whole-file walk shared by the integration test and the corpus report:
//! every archive (and every archive inside it), every DEX file (every class,
//! member, code item, try, handler, instruction, debug event, annotation and
//! static value), every binary XML document, every resource table (every
//! entry resolved) and every protobuf document of a bundle, with errors
//! grouped by reason, notes by kind, the manifest's outcome per release and
//! the signing schemes.

use std::collections::BTreeMap;

use apkscope::{
    Arsc, Axml, Dex, Error, Limits, Manifest, Note, Notes, Platform, Signing, Zip,
    arsc::{Config, PackageChunk},
    axml::Event,
    dex::{annotation::AnnotationSet, value::EncodedValue},
    manifest::NoTable,
    proto::{ProtoTable, XmlNode},
    res::ResId,
};

/// What a walk read, and what failed.
#[derive(Debug, Default)]
pub struct Walk {
    pub dex_files: usize,
    pub classes: usize,
    pub instructions: usize,
    pub xml_documents: usize,
    pub xml_events: usize,
    pub tables: usize,
    pub resolved: usize,
    pub protobuf: usize,
    pub archives: usize,
    pub errors: Vec<String>,
    /// Errors per reason.
    pub reasons: BTreeMap<String, usize>,
    /// Notes per kind.
    pub notes: BTreeMap<String, usize>,
    /// Manifest outcomes per release.
    pub refusals: BTreeMap<String, usize>,
    /// Signing schemes per archive.
    pub signing: BTreeMap<String, usize>,
}

/// A failure with a reason to group it by.
pub trait Reason {
    /// Returns the reason: an error's variant and the field it concerns.
    fn reason(&self) -> String;
}

impl Reason for Error {
    fn reason(&self) -> String {
        let debug = format!("{self:?}");
        let variant = debug.split([' ', '{', '(']).next().unwrap_or("").to_owned();
        format!("{variant} ({})", self.what())
    }
}

impl Reason for &str {
    fn reason(&self) -> String {
        (*self).to_owned()
    }
}

impl Walk {
    /// Records an error of the item at `at`.
    pub fn fail(&mut self, at: &str, what: impl Reason) {
        let reason = what.reason();
        *self.reasons.entry(reason.clone()).or_default() += 1;
        self.errors.push(format!("{at}: {reason}"));
    }

    /// Counts the notes of `notes`.
    pub fn notes<'n>(&mut self, notes: impl IntoIterator<Item = &'n Note>) {
        for n in notes {
            *self.notes.entry(format!("{:?}", n.kind)).or_default() += 1;
        }
    }
}

pub fn limits() -> Limits {
    Limits::NONE.with_value_depth(64)
}

pub fn value(v: &EncodedValue<'_>, at: &str, w: &mut Walk) {
    match v {
        EncodedValue::Array(a) => {
            for x in a.iter() {
                match x {
                    Ok(x) => value(&x, at, w),
                    Err(e) => w.fail(at, e),
                }
            }
        }
        EncodedValue::Annotation(a) => {
            for e in a.elements() {
                match e {
                    Ok(e) => value(&e.value, at, w),
                    Err(e) => w.fail(at, e),
                }
            }
        }
        _ => {}
    }
}

pub fn annotation_set(dex: &Dex<'_>, off: u32, at: &str, w: &mut Walk) {
    if off == 0 {
        return;
    }
    match AnnotationSet::parse(dex.data(), off as usize, &limits()) {
        Ok(set) => {
            for item in set.iter() {
                match item {
                    Ok(item) => value(&EncodedValue::Annotation(item.annotation()), at, w),
                    Err(e) => w.fail(at, e),
                }
            }
        }
        Err(e) => w.fail(at, e),
    }
}

/// Walks a DEX file; returns its class count.
pub fn dex(bytes: &[u8], at: &str, w: &mut Walk) -> usize {
    let (dex, mut notes) = match Dex::parse_with(bytes, &limits()) {
        Ok(d) => d,
        Err(e) => {
            w.fail(at, e);
            return 0;
        }
    };
    dex.audit(&limits(), &mut notes);
    w.notes(notes.iter());
    w.dex_files += 1;
    let mut classes = 0;
    for class in dex.classes() {
        classes += 1;
        if let Err(e) = class.descriptor() {
            w.fail(at, e);
        }
        match class.static_values(&limits()) {
            Ok(Some(a)) => value(&EncodedValue::Array(a), at, w),
            Ok(None) => {}
            Err(e) => w.fail(at, e),
        }
        match class.annotations() {
            Ok(Some(dir)) => {
                annotation_set(&dex, dir.class_annotations_off(), at, w);
                for m in dir.fields().iter().chain(dir.methods().iter()) {
                    annotation_set(&dex, m.annotations_off(), at, w);
                }
            }
            Ok(None) => {}
            Err(e) => w.fail(at, e),
        }
        let data = match class.data() {
            Ok(Some(d)) => d,
            Ok(None) => continue,
            Err(e) => {
                w.fail(at, e);
                continue;
            }
        };
        for f in data.fields() {
            match f
                .and_then(|f| dex.field(f.index))
                .and_then(|f| f.key().map(|_| ()))
            {
                Ok(()) => {}
                Err(e) => w.fail(at, e),
            }
        }
        for m in data.methods() {
            let m = match m {
                Ok(m) => m,
                Err(e) => {
                    w.fail(at, e);
                    continue;
                }
            };
            if let Err(e) = dex.method(m.index).and_then(|r| r.key().map(|_| ())) {
                w.fail(at, e);
            }
            if m.code_off == 0 {
                continue;
            }
            let code = match dex.code_at(m.code_off) {
                Ok(c) => c,
                Err(e) => {
                    w.fail(at, e);
                    continue;
                }
            };
            for t in code.tries() {
                match code.handler_at(t.handler_off()) {
                    Ok(h) => {
                        for p in h.pairs() {
                            if let Err(e) = p {
                                w.fail(at, e);
                            }
                        }
                    }
                    Err(e) => w.fail(at, e),
                }
            }
            for insn in code.instructions() {
                match insn {
                    Ok(_) => w.instructions += 1,
                    Err(e) => w.fail(at, e),
                }
            }
            if code.debug_info_off() != 0 {
                match dex.debug_info_at(code.debug_info_off()) {
                    Ok(info) => {
                        for e in info.events() {
                            if let Err(e) = e {
                                w.fail(at, e);
                            }
                        }
                    }
                    Err(e) => w.fail(at, e),
                }
            }
        }
    }
    w.classes += classes;
    classes
}

pub fn xml(bytes: &[u8], at: &str, w: &mut Walk) {
    let doc = match Axml::parse(bytes, &limits()) {
        Ok(d) => d,
        Err(e) => return w.fail(at, e),
    };
    w.xml_documents += 1;
    let mut notes = Notes::new(&limits());
    doc.audit(&mut notes);
    w.notes(doc.notes().iter().chain(notes.iter()));
    for e in doc.events() {
        match e {
            Ok(Event::StartElement(el)) => {
                for a in el.attributes() {
                    if let Err(e) = a {
                        w.fail(at, e);
                    }
                }
                w.xml_events += 1;
            }
            Ok(_) => w.xml_events += 1,
            Err(e) => w.fail(at, e),
        }
    }
}

pub fn table(bytes: &[u8], at: &str, w: &mut Walk) {
    let arsc = match Arsc::parse(bytes, &limits()) {
        Ok(a) => a,
        Err(e) => return w.fail(at, e),
    };
    w.tables += 1;
    w.notes(arsc.notes().iter());
    let config = Config::default();
    for package in arsc.packages() {
        let pkg = package.id();
        for chunk in package.chunks() {
            let PackageChunk::Type(ty) = chunk else {
                continue;
            };
            for (index, entry) in ty.entries() {
                if let Err(e) = entry {
                    w.fail(at, e);
                    continue;
                }
                let id = (pkg << 24) | (u32::from(ty.id()) << 16) | u32::from(index);
                match arsc.resolve(ResId(id), &config) {
                    Ok(_) => w.resolved += 1,
                    Err(e) => w.fail(at, e),
                }
            }
        }
    }
}

/// Walks the members of an archive, recursing into archives it holds.
pub fn archive(bytes: &[u8], at: &str, w: &mut Walk) {
    let zip = match Zip::parse(bytes, &limits()) {
        Ok(z) => z,
        Err(e) => return w.fail(at, e),
    };
    w.archives += 1;
    w.notes(zip.notes().iter());
    let schemes = match Signing::find(bytes) {
        Ok(s) => match s.schemes() {
            Ok(bits) => format!("block, schemes {bits:#06b}"),
            Err(e) => format!("block, bad pair: {}", e.reason()),
        },
        Err(e) => format!("no block: {}", e.reason()),
    };
    *w.signing.entry(schemes).or_default() += 1;
    let mut scratch = Vec::new();
    for e in zip.entries() {
        let name = e.name_str().into_owned();
        let here = format!("{at}!{name}");
        let data = match zip.read(&e, &mut scratch, &limits()) {
            Ok(r) => {
                if !r.crc_matches {
                    w.fail(&here, "crc");
                }
                r.data.to_vec()
            }
            Err(err) => {
                w.fail(&here, err);
                continue;
            }
        };
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".dex") {
            dex(&data, &here, w);
        } else if lower.ends_with(".apk") || lower.ends_with(".zip") {
            archive(&data, &here, w);
        } else if lower == "resources.arsc" {
            table(&data, &here, w);
        } else if lower.ends_with(".xml") && data.starts_with(&[3, 0]) {
            xml(&data, &here, w);
            if name == "AndroidManifest.xml" {
                refusals(&data, w);
            }
        } else if lower.ends_with("manifest/androidmanifest.xml")
            || lower.ends_with(".xml") && name.contains("/res/")
        {
            let doc = XmlNode::parse(&data);
            if let Err(e) = doc.element() {
                w.fail(&here, e);
            }
            w.protobuf += 1;
        } else if lower.ends_with("resources.pb") {
            let t = ProtoTable::parse(&data);
            for p in t.packages() {
                if let Err(e) = p {
                    w.fail(&here, e);
                }
            }
            w.protobuf += 1;
        }
    }
}

/// Counts the manifest's outcome on each release.
pub fn refusals(bytes: &[u8], w: &mut Walk) {
    let Ok(doc) = Axml::parse(bytes, &limits()) else {
        return;
    };
    let Ok(m) = Manifest::new(&doc) else {
        *w.refusals.entry("not a manifest".to_owned()).or_default() += 1;
        return;
    };
    for api in [21, 24, 28, 30, 33, 35, 37] {
        let outcome = match m.android_refusal(Platform::api(api), &NoTable) {
            Ok(None) => "accepted".to_owned(),
            Ok(Some(r)) => {
                let d = format!("{r:?}");
                d.split([' ', '{', '(']).next().unwrap_or("").to_owned()
            }
            Err(e) => e.reason(),
        };
        *w.refusals
            .entry(format!("API {api}: {outcome}"))
            .or_default() += 1;
    }
}
