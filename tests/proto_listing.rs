//! The protobuf resource readers against bundletool on the AAB of
//! `tests/samples/bundle/`: the module's manifest (`XmlNode`) equals
//! `bundletool dump manifest` element by element (names and attribute
//! values); the resource table (`resources.pb`) equals
//! `bundletool dump resources --values` entry by entry (ids, names, the
//! number of values, each value's kind and plain data).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items
)]

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

use apkscope::{
    Limits, Zip,
    bundle::Aab,
    proto::{Item, Primitive, ProtoTable, XmlNode, XmlNodeWalk},
};

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/samples/bundle")
}

fn module_entry(zip: &Zip<'_>, name: &str) -> Vec<u8> {
    let e = zip.by_name(name.as_bytes()).unwrap();
    let mut scratch = Vec::new();
    zip.read(&e, &mut scratch, &Limits::NONE)
        .unwrap()
        .data
        .to_vec()
}

/// The elements of bundletool's manifest dump: name and sorted
/// `qualified=value` attributes, in document order.
fn dumped_elements() -> Vec<(String, BTreeSet<String>)> {
    let text = std::fs::read_to_string(dir().join("app.aab.manifest.txt")).unwrap();
    let mut out = Vec::new();
    for tag in text.split('<').skip(1) {
        if tag.starts_with('/') {
            continue;
        }
        let body = tag.split('>').next().unwrap().trim_end_matches('/');
        let mut parts = body.splitn(2, ' ');
        let name = parts.next().unwrap().to_owned();
        let mut attrs = BTreeSet::new();
        let rest = parts.next().unwrap_or("");
        for a in rest.split("\" ").filter(|a| !a.trim().is_empty()) {
            let (k, v) = a.split_once("=\"").unwrap();
            if k.trim().starts_with("xmlns:") {
                continue;
            }
            attrs.insert(format!("{}={}", k.trim(), v.trim_end_matches('"')));
        }
        out.push((name, attrs));
    }
    out
}

#[test]
fn manifest_equals_bundletool() {
    let data = std::fs::read(dir().join("app.aab")).unwrap();
    let zip = Zip::parse(&data, &Limits::NONE).unwrap();
    let base = Aab::parse(&zip).unwrap().modules().next().unwrap();
    let manifest = module_entry(&zip, std::str::from_utf8(base.manifest().name()).unwrap());
    let root = XmlNode::parse(&manifest);
    let mut prefixes = BTreeMap::new();
    let mut ours = Vec::new();
    for node in XmlNodeWalk::new(root, 32) {
        let (node, _) = node.unwrap();
        let Some(e) = node.element().unwrap() else {
            continue;
        };
        for ns in e.namespaces() {
            let (p, u) = ns.unwrap();
            prefixes.insert(u.to_owned(), p.to_owned());
        }
        let mut attrs = BTreeSet::new();
        for a in e.attributes() {
            let a = a.unwrap();
            let ns = a.namespace_uri().unwrap();
            let q = if ns.is_empty() {
                a.name().unwrap().to_owned()
            } else {
                format!("{}:{}", prefixes[ns], a.name().unwrap())
            };
            attrs.insert(format!("{q}={}", a.value().unwrap()));
        }
        ours.push((e.name().unwrap().to_owned(), attrs));
    }
    assert_eq!(ours, dumped_elements());
}

/// The kind bundletool prints for one of our items.
fn kind(item: &Item<'_>) -> String {
    match item {
        Item::Reference { .. } => "REF".into(),
        Item::Str(_) => "STR".into(),
        Item::RawStr(_) => "RAW_STRING".into(),
        Item::StyledStr(_) => "STYLED_STR".into(),
        Item::File(_) => "FILE".into(),
        Item::Id => "ID".into(),
        Item::Primitive(p) => match p {
            Primitive::Boolean(_) => "BOOLEAN",
            Primitive::Dimension(_) => "DIMENSION",
            Primitive::Fraction(_) => "FRACTION",
            Primitive::Float(_) => "FLOAT",
            Primitive::IntDecimal(_) => "INT_DECIMAL",
            Primitive::IntHex(_) => "INT_HEXADECIMAL",
            Primitive::ColorArgb8(_) => "COLOR_ARGB8",
            Primitive::ColorRgb8(_) => "COLOR_RGB8",
            Primitive::ColorArgb4(_) => "COLOR_ARGB4",
            Primitive::ColorRgb4(_) => "COLOR_RGB4",
            Primitive::Null => "NULL",
            Primitive::Empty => "EMPTY",
            _ => "OTHER",
        }
        .into(),
        _ => "OTHER".into(),
    }
}

#[test]
fn table_equals_bundletool() {
    let data = std::fs::read(dir().join("app.aab")).unwrap();
    let zip = Zip::parse(&data, &Limits::NONE).unwrap();
    let table = module_entry(&zip, "base/resources.pb");
    // bundletool's listing: id, name, and per value its kind and text.
    let text = std::fs::read_to_string(dir().join("app.aab.resources.txt")).unwrap();
    let mut listed: BTreeMap<u32, (String, Vec<(String, String)>)> = BTreeMap::new();
    let mut current = 0;
    // A value starts on a tab-indented line; a configuration of several
    // fields continues on the following lines until " - [".
    let mut pending = String::new();
    for l in text.lines() {
        if let Some(rest) = l.strip_prefix("0x") {
            let (id, name) = rest.split_once(" - ").unwrap();
            current = u32::from_str_radix(id, 16).unwrap();
            listed.insert(current, (name.to_owned(), Vec::new()));
            continue;
        }
        if l.starts_with('\t') {
            pending.clear();
        }
        pending.push_str(l);
        pending.push('\n');
        if let Some((_, value)) = pending.split_once(" - [") {
            let (k, v) = value
                .trim_end()
                .split_once("] ")
                .unwrap_or((value.trim_end().trim_end_matches(']'), ""));
            listed
                .get_mut(&current)
                .unwrap()
                .1
                .push((k.to_owned(), v.to_owned()));
            pending.clear();
        }
    }
    let mut compared = 0;
    let mut seen = BTreeSet::new();
    for p in ProtoTable::parse(&table).packages() {
        let p = p.unwrap();
        assert_eq!(p.name().unwrap(), "org.dexscope.bundle");
        for t in p.types() {
            let t = t.unwrap();
            for e in t.entries() {
                let e = e.unwrap();
                let id = (p.id().unwrap() << 24) | (t.id().unwrap() << 16) | e.id().unwrap();
                let (name, values) = &listed[&id];
                assert_eq!(
                    name,
                    &format!("{}/{}", t.name().unwrap(), e.name().unwrap())
                );
                let ours: Vec<_> = e.values().map(|v| v.unwrap()).collect();
                assert_eq!(ours.len(), values.len(), "{name}");
                for (v, (k, text)) in ours.iter().zip(values) {
                    match v.item().unwrap() {
                        Some(item) => {
                            assert_eq!(&kind(&item), k, "{name}");
                            match item {
                                Item::Primitive(Primitive::Boolean(b)) => {
                                    assert_eq!(text, &b.to_string())
                                }
                                // A Java int: the data signed.
                                Item::Primitive(Primitive::Dimension(d)) => {
                                    assert_eq!(text, &(d as i32).to_string())
                                }
                                Item::Primitive(
                                    Primitive::ColorArgb8(c) | Primitive::ColorArgb4(c),
                                ) => {
                                    assert_eq!(text, &format!("#{c:08x}"))
                                }
                                Item::Primitive(
                                    Primitive::ColorRgb8(c) | Primitive::ColorRgb4(c),
                                ) => {
                                    assert_eq!(text, &format!("#{:06x}", c & 0xff_ffff))
                                }
                                // bundletool escapes `\`, `"` and newlines.
                                Item::Str(s) => {
                                    let escaped = s
                                        .replace('\\', "\\\\")
                                        .replace('"', "\\\"")
                                        .replace('\n', "\\n");
                                    assert_eq!(text, &format!("\"{escaped}\""))
                                }
                                _ => {}
                            }
                        }
                        None => assert!(v.is_compound().unwrap(), "{name}"),
                    }
                    compared += 1;
                }
                seen.insert(id);
            }
        }
    }
    assert_eq!(seen, listed.keys().copied().collect());
    assert!(compared > 30, "{compared}");
}
