//! Binary XML documents, the manifest's facts, and App Bundle protobuf XML.

use std::fmt::Write as _;

use apkscope::{
    Arsc, Axml, Manifest, Notes, Platform,
    arsc::Config,
    manifest::{FrameworkNames, NoTable, Resolve, TableResolver, write_lite_string},
    proto::{XmlElement, XmlNode},
};

use crate::{archive::RELEASES, limits, out::Out};

/// Parses a binary XML document, writes its notes and its refusal by each
/// release to the log, and returns it.
fn parse<'a>(bytes: &'a [u8], name: &str, out: &mut Out) -> Option<Axml<'a>> {
    let doc = match Axml::parse(bytes, &limits()) {
        Ok(d) => d,
        Err(e) => {
            out.error(name, e);
            return None;
        }
    };
    let mut notes = Notes::new(&limits());
    doc.audit(&mut notes);
    out.collected(name, doc.notes());
    out.collected(name, &notes);
    for api in RELEASES {
        if let Some(r) = doc.android_refusal(Platform::api(api)) {
            out.log(format_args!(
                "{name}: Android API {api} refuses the document: {r:?}"
            ));
        }
    }
    for e in doc.events() {
        if let Err(e) = e {
            out.error(format_args!("{name} events"), e);
            break;
        }
    }
    Some(doc)
}

/// Writes a document as XML (`res/...` keeps its path) and, for the
/// manifest, as `aapt2 dump xmltree` prints it.
fn write(doc: &Axml<'_>, path: &str, out: &mut Out) {
    let mut xml = String::new();
    if let Err(e) = doc.write_xml(&FrameworkNames, &mut xml) {
        out.error(format_args!("{path} as XML"), e);
    }
    out.text(path, &xml);
}

/// Unpacks a binary XML document other than the manifest.
pub fn document(bytes: &[u8], name: &str, _table: Option<&Arsc<'_>>, out: &mut Out) {
    if let Some(doc) = parse(bytes, name, out) {
        let path = if name.starts_with("res/") {
            name.to_owned()
        } else {
            format!("xml/{name}")
        };
        write(&doc, &path, out);
    }
}

/// Unpacks the manifest: as XML, as a tree, and its facts.
pub fn manifest(bytes: &[u8], table: Option<&Arsc<'_>>, out: &mut Out) {
    let Some(doc) = parse(bytes, "AndroidManifest.xml", out) else {
        return;
    };
    write(&doc, "AndroidManifest.xml", out);
    let mut tree = String::new();
    if let Err(e) = doc.write_xmltree(Platform::LATEST, &mut tree) {
        out.error("AndroidManifest.xml as a tree", e);
    }
    out.text("AndroidManifest.xmltree.txt", &tree);
    let m = match Manifest::new(&doc) {
        Ok(m) => m,
        Err(e) => return out.error("manifest", e),
    };
    let config = Config::default();
    let text = match table {
        Some(table) => facts(
            &m,
            &TableResolver {
                table,
                config: &config,
            },
            out,
        ),
        None => facts(&m, &NoTable, out),
    };
    out.text("manifest.txt", &text);
}

/// The text of an attribute as the package parser reads it.
fn lite(a: Option<apkscope::axml::Attribute<'_>>) -> String {
    let mut s = String::new();
    match a {
        Some(a) => match write_lite_string(&a, &mut s) {
            Ok(true) => s,
            Ok(false) => "(no value)".to_owned(),
            Err(_) => "(unwritable)".to_owned(),
        },
        None => "(absent)".to_owned(),
    }
}

/// Writes the manifest's facts, resolving values through `r`.
fn facts<'a, R: Resolve<'a>>(m: &Manifest<'_, 'a>, r: &R, out: &mut Out) -> String {
    let mut t = String::new();
    let _ = writeln!(t, "package: {}", lite(m.package()));
    let _ = writeln!(t, "versionCode: {}", lite(m.version_code()));
    let _ = writeln!(t, "versionCodeMajor: {}", lite(m.version_code_major()));
    let _ = writeln!(t, "versionName: {}", lite(m.version_name()));
    match (m.min_sdk(r), m.target_sdk(r)) {
        (Ok(min), Ok(target)) => {
            let _ = writeln!(t, "sdk: min {min:?}, target {target:?}");
        }
        (Err(e), _) | (_, Err(e)) => out.error("manifest sdk", e),
    }
    for p in m.uses_permissions() {
        match p {
            Ok(p) => {
                let _ = writeln!(t, "uses-permission: {}", lite(p.name()));
            }
            Err(e) => out.error("manifest uses-permission", e),
        }
    }
    for p in m.permissions() {
        match p {
            Ok(p) => {
                let _ = writeln!(t, "permission: {}", lite(p.name()));
            }
            Err(e) => out.error("manifest permission", e),
        }
    }
    match m.application() {
        Ok(Some(app)) => {
            for c in app.components() {
                let c = match c {
                    Ok(c) => c,
                    Err(e) => {
                        out.error("manifest component", e);
                        continue;
                    }
                };
                let mut class = String::new();
                if let Err(e) = c.write_class_name(r, &mut class) {
                    out.error("manifest component name", e);
                }
                let exported = match c.exported(Platform::LATEST, r) {
                    Ok(x) => format!(
                        "exported {} (declared {}, {} intent filters)",
                        x.effective, x.declared, x.intent_filters
                    ),
                    Err(e) => format!("exported unknown: {e}"),
                };
                let _ = writeln!(t, "{:?}: {class}, {exported}", c.kind());
                for f in c.intent_filters() {
                    match f {
                        Ok(f) => {
                            let name = |a: apkscope::Result<apkscope::axml::Attribute<'_>>| {
                                a.map_or_else(|e| format!("({e})"), |a| lite(Some(a)))
                            };
                            let actions: Vec<String> = f.actions().map(name).collect();
                            let categories: Vec<String> = f.categories().map(name).collect();
                            let _ = writeln!(
                                t,
                                "  intent-filter: actions {actions:?}, categories {categories:?}"
                            );
                        }
                        Err(e) => out.error("manifest intent filter", e),
                    }
                }
            }
        }
        Ok(None) => {
            let _ = writeln!(t, "application: absent");
        }
        Err(e) => out.error("manifest application", e),
    }
    for api in RELEASES {
        let verdict = match m.android_refusal(Platform::api(api), r) {
            Ok(None) => "accepted".to_owned(),
            Ok(Some(refusal)) => format!("refused: {refusal:?}"),
            Err(e) => format!("unknown: {e}"),
        };
        let _ = writeln!(t, "Android API {api}: {verdict}");
        out.log(format_args!("manifest: Android API {api}: {verdict}"));
    }
    t
}

/// The deepest protobuf element written.
const MAX_DEPTH: usize = 128;

/// Writes an App Bundle module's protobuf XML as text XML.
pub fn proto(bytes: &[u8], name: &str, out: &mut Out) {
    let mut t = String::new();
    match XmlNode::parse(bytes).element() {
        Ok(Some(e)) => element(&e, 0, &mut t, name, out),
        Ok(None) => out.log(format_args!("{name}: protobuf XML without an element")),
        Err(e) => out.error(name, e),
    }
    out.text(&format!("proto/{name}"), &t);
}

fn element(e: &XmlElement<'_>, depth: usize, t: &mut String, name: &str, out: &mut Out) {
    if depth > MAX_DEPTH {
        out.log(format_args!("{name}: deeper than {MAX_DEPTH} elements"));
        return;
    }
    let pad = "  ".repeat(depth);
    let _ = write!(t, "{pad}<{}", e.name().unwrap_or("?"));
    for a in e.attributes() {
        match a {
            Ok(a) => {
                let id = a.resource_id().unwrap_or(0);
                let _ = write!(
                    t,
                    " {}=\"{}\"",
                    a.name().unwrap_or("?"),
                    a.value().unwrap_or("?").replace('"', "&quot;")
                );
                if id != 0 {
                    let _ = write!(t, "(@{id:#010x})");
                }
            }
            Err(err) => out.error(format_args!("{name} attribute"), err),
        }
    }
    let _ = writeln!(t, ">");
    for c in e.children() {
        match c {
            Ok(c) => match c.element() {
                Ok(Some(child)) => element(&child, depth + 1, t, name, out),
                Ok(None) => {
                    if let Ok(Some(text)) = c.text() {
                        let _ = writeln!(t, "{pad}  {}", text.trim());
                    }
                }
                Err(err) => out.error(format_args!("{name} node"), err),
            },
            Err(err) => out.error(format_args!("{name} node"), err),
        }
    }
    let _ = writeln!(t, "{pad}</{}>", e.name().unwrap_or("?"));
}
