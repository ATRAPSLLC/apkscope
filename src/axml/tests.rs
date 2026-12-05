use super::*;
use crate::res::{ResId, Value, pool::UTF8_FLAG};

const ANDROID: &str = "http://schemas.android.com/apk/res/android";
const NONE: u32 = 0xffff_ffff;

/// A UTF-8 string pool chunk.
fn pool(strings: &[&str]) -> Vec<u8> {
    let mut data = Vec::new();
    let mut offsets = Vec::new();
    for s in strings {
        offsets.push(data.len() as u32);
        let n16 = s.encode_utf16().count();
        for n in [n16, s.len()] {
            if n > 0x7f {
                data.push(0x80 | (n >> 8) as u8);
            }
            data.push(n as u8);
        }
        data.extend_from_slice(s.as_bytes());
        data.push(0);
    }
    while data.len() % 4 != 0 {
        data.push(0);
    }
    let start = 28 + 4 * strings.len();
    let mut d = Vec::new();
    d.extend_from_slice(&1_u16.to_le_bytes());
    d.extend_from_slice(&28_u16.to_le_bytes());
    d.extend_from_slice(&((start + data.len()) as u32).to_le_bytes());
    d.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    d.extend_from_slice(&0_u32.to_le_bytes());
    d.extend_from_slice(&UTF8_FLAG.to_le_bytes());
    d.extend_from_slice(&(start as u32).to_le_bytes());
    d.extend_from_slice(&0_u32.to_le_bytes());
    for o in offsets {
        d.extend_from_slice(&o.to_le_bytes());
    }
    d.extend_from_slice(&data);
    d
}

/// A resource map chunk.
fn map(ids: &[u32]) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&0x0180_u16.to_le_bytes());
    d.extend_from_slice(&8_u16.to_le_bytes());
    d.extend_from_slice(&((8 + 4 * ids.len()) as u32).to_le_bytes());
    for id in ids {
        d.extend_from_slice(&id.to_le_bytes());
    }
    d
}

/// A node with a 16-byte header, line `line`, no comment, extension `ext`.
fn node(t: u16, line: u32, ext: &[u8]) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&t.to_le_bytes());
    d.extend_from_slice(&16_u16.to_le_bytes());
    d.extend_from_slice(&((16 + ext.len()) as u32).to_le_bytes());
    d.extend_from_slice(&line.to_le_bytes());
    d.extend_from_slice(&NONE.to_le_bytes());
    d.extend_from_slice(ext);
    d
}

fn words(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn ns(start: bool, prefix: u32, uri: u32) -> Vec<u8> {
    node(if start { 0x100 } else { 0x101 }, 1, &words(&[prefix, uri]))
}

/// An attribute: namespace, name, raw value, data type, data.
type Attr = (u32, u32, u32, u8, u32);

fn element_with(ns: u32, name: u32, attrs: &[Attr], start: u16, stride: u16, line: u32) -> Vec<u8> {
    let mut ext = words(&[ns, name]);
    for v in [start, stride, attrs.len() as u16, 0, 0, 0] {
        ext.extend_from_slice(&v.to_le_bytes());
    }
    ext.resize(usize::from(start), 0);
    for (k, &(a_ns, a_name, raw, t, data)) in attrs.iter().enumerate() {
        let at = usize::from(start) + usize::from(stride) * k;
        ext.resize(ext.len().max(at + 20), 0);
        let mut rec = words(&[a_ns, a_name, raw]);
        rec.extend_from_slice(&8_u16.to_le_bytes());
        rec.extend_from_slice(&[0, t]);
        rec.extend_from_slice(&data.to_le_bytes());
        ext[at..at + 20].copy_from_slice(&rec);
    }
    node(0x102, line, &ext)
}

fn element(ns: u32, name: u32, attrs: &[Attr]) -> Vec<u8> {
    element_with(ns, name, attrs, 20, 20, 2)
}

fn end(ns: u32, name: u32) -> Vec<u8> {
    node(0x103, 3, &words(&[ns, name]))
}

fn text(index: u32) -> Vec<u8> {
    let mut ext = words(&[index]);
    ext.extend_from_slice(&[8, 0, 0, 0]);
    ext.extend_from_slice(&0_u32.to_le_bytes());
    node(0x104, 4, &ext)
}

fn document(parts: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = parts.concat();
    let mut d = Vec::new();
    d.extend_from_slice(&3_u16.to_le_bytes());
    d.extend_from_slice(&8_u16.to_le_bytes());
    d.extend_from_slice(&((8 + body.len()) as u32).to_le_bytes());
    d.extend_from_slice(&body);
    d
}

/// Strings: 0 android, 1 uri, 2 manifest, 3 name, 4 a.b, 5 item, 6 text,
/// 7 x, 8 empty.
fn strings() -> Vec<u8> {
    pool(&[
        "android", ANDROID, "manifest", "name", "a.b", "item", "hi <&>", "x", "",
    ])
}

fn sample() -> Vec<u8> {
    document(&[
        strings(),
        map(&[0, 0, 0, 0x0101_0003]),
        ns(true, 0, 1),
        element(
            NONE,
            2,
            &[(1, 3, 4, 3, 4), (NONE, 7, NONE, 0x10, 0xffff_fff6)],
        ),
        element(NONE, 5, &[]),
        text(6),
        end(NONE, 5),
        element(NONE, 5, &[]),
        end(NONE, 5),
        end(NONE, 2),
        ns(false, 0, 1),
    ])
}

fn kinds(e: &Result<Event<'_>>) -> &'static str {
    match e {
        Ok(Event::StartNamespace(_)) => "N",
        Ok(Event::EndNamespace(_)) => "n",
        Ok(Event::StartElement(_)) => "E",
        Ok(Event::EndElement(_)) => "e",
        Ok(Event::Text(_)) => "T",
        Err(_) => "!",
    }
}

#[test]
fn events_in_order_with_their_fields() {
    let d = sample();
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    assert!(doc.notes().is_empty());
    assert_eq!(doc.android_refusal(Platform::LATEST), None);
    assert_eq!(doc.end(), d.len());
    assert_eq!(doc.header().chunk_type(), XML);
    assert_eq!(doc.pool().len(), 9);
    assert_eq!(doc.resource_map().len(), 4);
    let order: String = doc.events().map(|e| kinds(&e)).collect();
    assert_eq!(order, "NEETeEeen");
    let root = doc.root().unwrap().unwrap();
    assert_eq!(root.name().unwrap().as_str(), Some("manifest"));
    assert!(root.namespace().is_none());
    assert_eq!((root.line(), root.attribute_count()), (2, 2));
    assert!(root.node.comment().is_none());
    let a = root.attribute(0).unwrap();
    assert_eq!(a.namespace().unwrap().as_str(), Some(ANDROID));
    assert_eq!(a.name().unwrap().as_str(), Some("name"));
    assert_eq!(a.resource_id(), Some(ResId(0x0101_0003)));
    assert_eq!(a.raw_value().unwrap().as_str(), Some("a.b"));
    assert_eq!(a.value(), Value::String(4));
    let b = root.attribute(1).unwrap();
    assert!(b.namespace().is_none() && b.raw_value().is_none() && b.resource_id().is_none());
    assert_eq!(b.value(), Value::Int(-10));
    assert!(root.attribute(2).is_err());
    assert_eq!(root.attributes().len(), 2);
    assert_eq!(root.find(ResId(0x0101_0003)), Some(a));
    assert_eq!(root.find_name(Some(ANDROID), "name"), Some(a));
    assert_eq!(root.find_name(None, "x"), Some(b));
    assert_eq!(root.find_name(None, "name"), None);
    assert!(root.flag().is_none() && root.fault().is_none());
    let children: Vec<_> = doc.children(&root).map(|c| c.unwrap().offset()).collect();
    assert_eq!(children.len(), 2);
    let first = doc.children(&root).next().unwrap().unwrap();
    assert_eq!(doc.children(&first).count(), 0);
    let t = doc
        .events()
        .find_map(|e| match e {
            Ok(Event::Text(t)) => Some(t),
            _ => None,
        })
        .unwrap();
    assert_eq!(t.text().unwrap().as_str(), Some("hi <&>"));
    assert_eq!(t.typed().data_type(), 0);
}

#[test]
fn xmltree_text() {
    let d = sample();
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    let mut out = String::new();
    doc.write_xmltree(Platform::LATEST, &mut out).unwrap();
    let want = format!(
        "N: android={ANDROID} (line=1)\n  E: manifest (line=2)\n    A: {ANDROID}:name(0x01010003)=\"a.b\" (Raw: \"a.b\")\n    A: x=-10\n      E: item (line=2)\n          T: 'hi <&>'\n      E: item (line=2)\n"
    );
    assert_eq!(out, want);
}

struct Names;

impl AttrNames for Names {
    fn name(&self, id: ResId) -> Option<&str> {
        (id.0 == 0x0101_0003).then_some("name")
    }
}

#[test]
fn xml_text() {
    let d = sample();
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    let mut out = String::new();
    doc.write_xml(&NoNames, &mut out).unwrap();
    let want = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<manifest xmlns:android=\"{ANDROID}\" android:name=\"a.b\" x=\"-10\">\n  <item>\n    hi &lt;&amp;&gt;\n  </item>\n  <item/>\n</manifest>\n"
    );
    assert_eq!(out, want);
}

#[test]
fn xml_text_names_prefixes_and_open_elements() {
    // An attribute without a stored name (string 8 is empty), a namespace no
    // declaration covers, a default namespace, and a root left open.
    let d = document(&[
        pool(&[
            "",
            ANDROID,
            "manifest",
            "name",
            "a\"b\nc",
            "http://e/x",
            "k",
        ]),
        map(&[0, 0, 0x0101_0003, 0, 0, 0, 0x0101_0004]),
        ns(true, 0, 1),
        element(
            1,
            2,
            &[
                (1, 0, 4, 3, 4),
                (5, 6, NONE, 0x12, 1),
                (1, 3, NONE, 1, 0x7f01_0000),
            ],
        ),
        element(NONE, 6, &[(NONE, 2, NONE, 0, 0)]),
        end(NONE, 6),
    ]);
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    let mut out = String::new();
    doc.write_xml(&Names, &mut out).unwrap();
    let want = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<manifest xmlns=\"{ANDROID}\" xmlns:ns5=\"http://e/x\" _=\"a&quot;b&#10;c\" ns5:k=\"true\" name=\"@0x7f010000\">\n  <k manifest=\"@null\"/>\n</manifest>\n"
    );
    assert_eq!(out, want);
    // The attribute without a stored name takes its name from the map:
    // index 0 has no id, so it is `_`; give index 0 an id and `Names` names it.
    let d2 = doc_with_map(&[0x0101_0003]);
    let doc2 = Axml::parse(&d2, &Limits::NONE).unwrap();
    let mut out2 = String::new();
    doc2.write_xml(&Names, &mut out2).unwrap();
    assert!(out2.contains(" name=\"v\""), "{out2}");
    let mut out3 = String::new();
    doc2.write_xml(&NoNames, &mut out3).unwrap();
    assert!(out3.contains(" _0x01010003=\"v\""), "{out3}");
}

fn doc_with_map(ids: &[u32]) -> Vec<u8> {
    document(&[
        pool(&["", "e", "v"]),
        map(ids),
        element(NONE, 1, &[(NONE, 0, 2, 3, 2)]),
        end(NONE, 1),
    ])
}

#[test]
fn xmltree_on_shapes_aapt2_cannot_list() {
    // Text and an end before any element, then two top-level elements.
    let d = document(&[
        strings(),
        text(6),
        end(NONE, 5),
        element(NONE, 5, &[]),
        end(NONE, 5),
        element(NONE, 2, &[]),
        end(NONE, 2),
    ]);
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    let mut out = String::new();
    doc.write_xmltree(Platform::LATEST, &mut out).unwrap();
    assert_eq!(out, "T: 'hi <&>'\nE: item (line=2)\nE: manifest (line=2)\n");
    let mut notes = Notes::new(&Limits::NONE);
    doc.audit(&mut notes);
    assert_eq!(notes.count(NoteKind::UnbalancedElement), 1);
}

#[test]
fn text_escapes_in_xmltree() {
    let d = document(&[
        pool(&["r", "a\\b\n\"c\""]),
        element(NONE, 0, &[]),
        text(1),
        end(NONE, 0),
    ]);
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    let mut out = String::new();
    doc.write_xmltree(Platform::LATEST, &mut out).unwrap();
    assert_eq!(out, "E: r (line=2)\n    T: 'a\\\\b\\n\\\"c\\\"'\n");
}

#[test]
fn first_node_after_the_header_is_skipped() {
    // The walk starts at the chunk after the first node.
    let d = document(&[
        element(NONE, 0, &[]),
        element(NONE, 1, &[]),
        end(NONE, 1),
        end(NONE, 0),
    ]);
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    assert!(doc.notes().contains(NoteKind::FirstNodeSkipped));
    assert_eq!(doc.root().unwrap().unwrap().offset(), 8 + 36);
    assert_eq!(
        doc.android_refusal(Platform::api(21)),
        Some(XmlRefusal::NoStringPool)
    );
}

#[test]
fn refusals_list_every_refusing_release() {
    let none = document(&[strings()]);
    let none = Axml::parse(&none, &Limits::NONE).unwrap();
    let refusals: Vec<_> = none.refusals().collect();
    assert_eq!(refusals.len(), Platform::studied().len());
    assert!(refusals.iter().zip(Platform::studied()).all(
        |(&(platform, refusal), studied)| platform == studied && refusal == XmlRefusal::NoRoot
    ));
}

#[test]
fn refusals_in_android_order() {
    // No node at all.
    let d = document(&[strings()]);
    let doc_ = Axml::parse(&d, &Limits::NONE).unwrap();
    assert_eq!(
        doc_.android_refusal(Platform::api(21)),
        Some(XmlRefusal::NoRoot)
    );
    assert!(doc_.events().next().is_none());
    assert!(doc_.root().unwrap().is_none());
    // An unaligned chunk before the first node.
    let mut bad = strings();
    bad.extend_from_slice(&[0; 4]);
    let n = (bad.len() - 2) as u32;
    bad[4..8].copy_from_slice(&n.to_le_bytes());
    let d = document(&[bad, element(NONE, 0, &[]), end(NONE, 0)]);
    let r = Axml::parse(&d, &Limits::NONE)
        .unwrap()
        .android_refusal(Platform::api(21));
    assert!(
        matches!(
            r,
            Some(XmlRefusal::PreludeChunk {
                offset: 8,
                fault: ChunkFault::Unaligned
            })
        ),
        "{r:?}"
    );
    // A first element too small for its extension.
    let mut small = element(NONE, 0, &[]);
    small[4..8].copy_from_slice(&32_u32.to_le_bytes());
    small.truncate(32);
    let d = document(&[strings(), small, end(NONE, 0)]);
    let doc_ = Axml::parse(&d, &Limits::NONE).unwrap();
    assert!(matches!(
        doc_.android_refusal(Platform::api(21)),
        Some(XmlRefusal::RootNode {
            fault: NodeFault::StartTooSmall,
            ..
        })
    ));
    // Attributes that run past their node.
    let mut over = element(NONE, 0, &[(NONE, 0, NONE, 0x10, 1)]);
    over[16 + 12..16 + 14].copy_from_slice(&2_u16.to_le_bytes());
    let d = document(&[strings(), over, end(NONE, 0)]);
    assert!(matches!(
        Axml::parse(&d, &Limits::NONE)
            .unwrap()
            .android_refusal(Platform::api(21)),
        Some(XmlRefusal::RootNode {
            fault: NodeFault::AttributesOverrun,
            ..
        })
    ));
    // A node too small for its type's extension.
    let tiny = node(0x103, 1, &[0; 4]);
    let d = document(&[strings(), tiny, element(NONE, 0, &[])]);
    assert!(matches!(
        Axml::parse(&d, &Limits::NONE)
            .unwrap()
            .android_refusal(Platform::api(21)),
        Some(XmlRefusal::RootNode {
            fault: NodeFault::ExtensionTooSmall,
            ..
        })
    ));
    // A pool chunk whose header runs past the data leaves no room for a
    // root: the document has none.
    let mut d = document(&[vec![1, 0, 8, 0, 8, 0, 0, 0], node(0x150, 1, &[])]);
    d.push(0);
    d[4..8].copy_from_slice(&33_u32.to_le_bytes());
    let doc_ = Axml::parse(&d, &Limits::NONE).unwrap();
    assert!(doc_.pool().is_empty());
    assert!(matches!(
        doc_.android_refusal(Platform::api(21)),
        Some(XmlRefusal::RootNode { .. })
    ));
    // An attribute stride below 20 on the root: Android 17 only.
    let d = document(&[
        strings(),
        element_with(NONE, 2, &[(NONE, 3, NONE, 0x10, 1)], 20, 16, 2),
        end(NONE, 2),
    ]);
    let doc_ = Axml::parse(&d, &Limits::NONE).unwrap();
    assert_eq!(doc_.android_refusal(Platform::api(36)), None);
    assert!(matches!(
        doc_.android_refusal(Platform::api(37)),
        Some(XmlRefusal::RootNode {
            fault: NodeFault::AttributeSize,
            ..
        })
    ));
    assert_eq!(XmlRefusal::OuterType.since(), 35);
    assert_eq!(XmlRefusal::NoRoot.since(), 21);
}

#[test]
fn a_bad_node_ends_the_walk() {
    let mut bad = end(NONE, 5);
    bad[2..4].copy_from_slice(&12_u16.to_le_bytes());
    let d = document(&[strings(), element(NONE, 2, &[]), bad, end(NONE, 2)]);
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    let mut events = doc.events();
    assert!(events.next().unwrap().is_ok());
    assert_eq!(events.depth(), 1);
    assert!(matches!(
        events.next(),
        Some(Err(Error::Malformed {
            what: "xml node",
            ..
        }))
    ));
    assert!(events.next().is_none());
    assert_eq!(
        events.fault().map(|f| f.1),
        Some(NodeFault::Chunk(ChunkFault::HeaderTooSmall))
    );
    let mut out = String::new();
    assert!(doc.write_xmltree(Platform::LATEST, &mut out).is_err());
    assert_eq!(out, "E: manifest (line=2)\n");
    let mut xml = String::new();
    assert!(doc.write_xml(&NoNames, &mut xml).is_err());
    assert!(xml.ends_with("<manifest/>\n"), "{xml}");
}

#[test]
fn unknown_nodes_and_late_chunks_are_skipped() {
    let unknown = node(0x150, 1, &[0; 8]);
    let d = document(&[
        strings(),
        element(NONE, 2, &[]),
        unknown,
        strings(),
        end(NONE, 2),
    ]);
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    let order: String = doc.events().map(|e| kinds(&e)).collect();
    assert_eq!(order, "Ee");
    let mut notes = Notes::new(&Limits::NONE);
    doc.audit(&mut notes);
    assert_eq!(notes.count(NoteKind::UnknownChunk), 2);
}

#[test]
fn limits_end_the_walk() {
    let d = sample();
    let few = Limits::NONE.with_xml_nodes(2);
    let doc = Axml::parse(&d, &few).unwrap();
    let mut events = doc.events();
    assert!(events.next().unwrap().is_ok());
    assert!(events.next().unwrap().is_ok());
    assert!(matches!(
        events.next(),
        Some(Err(Error::LimitExceeded {
            what: "xml_nodes",
            ..
        }))
    ));
    assert!(events.next().is_none());
    let shallow = Limits::NONE.with_xml_depth(1);
    let doc = Axml::parse(&d, &shallow).unwrap();
    let errs: Vec<_> = doc.events().filter_map(|e| e.err()).collect();
    assert!(matches!(
        errs.as_slice(),
        [Error::LimitExceeded {
            what: "xml_depth",
            ..
        }]
    ));
}

#[test]
fn flag_extension() {
    // attributeStart 28 with a flag extension: descriptor 1, negated, name 7.
    let mut el = element_with(NONE, 2, &[(NONE, 3, NONE, 0x10, 1)], 28, 20, 2);
    el[16 + 20] = 1;
    el[16 + 21] = 1;
    el[16 + 24..16 + 28].copy_from_slice(&7_u32.to_le_bytes());
    let d = document(&[strings(), el, end(NONE, 2)]);
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    let root = doc.root().unwrap().unwrap();
    let flag = root.flag().unwrap();
    assert!(flag.negated);
    assert_eq!(
        (flag.name_index, flag.name.unwrap().as_str()),
        (7, Some("x"))
    );
    assert_eq!(root.attribute(0).unwrap().value(), Value::Int(1));
    let mut notes = Notes::new(&Limits::NONE);
    doc.audit(&mut notes);
    assert!(!notes.contains(NoteKind::AttributeStart));
}

#[test]
fn audit_notes() {
    // A node header of 20 bytes, a string index past the pool, an end with
    // no start, an element left open, and a lone surrogate in a UTF-16
    // pool's string.
    let mut wide = element(NONE, 2, &[(NONE, 99, NONE, 3, 77)]);
    wide[2..4].copy_from_slice(&20_u16.to_le_bytes());
    wide.splice(16..16, [0_u8; 4]);
    let n = wide.len() as u32;
    wide[4..8].copy_from_slice(&n.to_le_bytes());
    let d = document(&[
        strings(),
        wide,
        end(NONE, 2),
        end(NONE, 2),
        element(NONE, 2, &[]),
    ]);
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    let mut notes = Notes::new(&Limits::NONE);
    doc.audit(&mut notes);
    assert_eq!(notes.count(NoteKind::ChunkHeaderSize), 1);
    assert_eq!(notes.count(NoteKind::StringIndexOutOfRange), 2);
    assert_eq!(notes.count(NoteKind::UnbalancedElement), 2);
    let root = doc.root().unwrap().unwrap();
    assert!(root.attribute(0).unwrap().name().is_none());
    // UTF-16 pool with a lone surrogate.
    let mut p16 = Vec::new();
    for v in [
        1_u16, 28, 40, 0, 1, 0, 0, 0, 0, 0, 32, 0, 0, 0, 0, 0, 1, 0xd800, 0, 0,
    ] {
        p16.extend_from_slice(&v.to_le_bytes());
    }
    let d = document(&[p16, element(NONE, 0, &[]), end(NONE, 0)]);
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    let mut notes = Notes::new(&Limits::NONE);
    doc.audit(&mut notes);
    assert!(notes.contains(NoteKind::BadUtf16), "{notes:?}");
    let mut out = String::new();
    doc.write_xmltree(Platform::LATEST, &mut out).unwrap();
    assert_eq!(out, "E: \u{fffd} (line=2)\n");
}

#[test]
fn repeated_and_unknown_prelude_chunks() {
    let odd = {
        let mut c = vec![0x42, 0, 8, 0, 16, 0, 0, 0];
        c.extend_from_slice(&[0; 8]);
        c
    };
    let d = document(&[
        pool(&["old"]),
        odd,
        map(&[1]),
        map(&[2]),
        strings(),
        element(NONE, 2, &[]),
        end(NONE, 2),
    ]);
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    assert_eq!(doc.notes().count(NoteKind::RepeatedChunk), 2);
    assert_eq!(doc.notes().count(NoteKind::UnknownChunk), 1);
    assert_eq!(doc.pool().len(), 9);
    assert_eq!(doc.resource_map().get(0), Some(ResId(2)));
}

#[test]
fn declared_size_and_outer_type() {
    let mut d = sample();
    d.extend_from_slice(&[0; 8]);
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    assert!(doc.notes().contains(NoteKind::DeclaredFileSize));
    assert_eq!(doc.end(), d.len() - 8);
    assert_eq!(doc.android_refusal(Platform::LATEST), None);
    let mut t = sample();
    t[0] = 2;
    let doc = Axml::parse(&t, &Limits::NONE).unwrap();
    assert!(doc.notes().contains(NoteKind::OuterChunkType));
    assert_eq!(doc.android_refusal(Platform::api(34)), None);
    assert_eq!(
        doc.android_refusal(Platform::api(35)),
        Some(XmlRefusal::OuterType)
    );
    assert!(Axml::parse(&t[..7], &Limits::NONE).is_err());
    let mut big = sample();
    let n = big.len() as u32 + 4;
    big[4..8].copy_from_slice(&n.to_le_bytes());
    let doc = Axml::parse(&big, &Limits::NONE).unwrap();
    assert_eq!(
        doc.android_refusal(Platform::api(21)),
        Some(XmlRefusal::OuterBounds)
    );
    // The walk stays within the data.
    assert_eq!(doc.events().filter(|e| e.is_ok()).count(), 9);
}

#[test]
fn string_values_as_written_or_typed() {
    // The typed string's index equals the raw value's: printed as written.
    // It differs (no raw value): printed as a typed value, here a file
    // reference. A styled string prints its spans.
    let d = document(&[
        pool(&["e", "a", "res/x.xml", "b"]),
        element(NONE, 0, &[(NONE, 1, 2, 3, 2), (NONE, 3, NONE, 3, 2)]),
        end(NONE, 0),
    ]);
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    let mut out = String::new();
    doc.write_xmltree(Platform::LATEST, &mut out).unwrap();
    assert_eq!(
        out,
        "E: e (line=2)\n  A: a=\"res/x.xml\" (Raw: \"res/x.xml\")\n  A: b=(file) res/x.xml type=XML\n"
    );
}

#[test]
fn a_node_ending_at_the_end_is_not_reached() {
    // `ResXMLTree::init` scans while a chunk ends before the document's end,
    // so a lone element that ends exactly there is never found.
    let d = document(&[strings(), element(NONE, 2, &[])]);
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    assert_eq!(
        doc.android_refusal(Platform::api(21)),
        Some(XmlRefusal::NoRoot)
    );
    assert!(doc.events().next().is_none());
    // One more chunk after it, and it is.
    let d = document(&[strings(), element(NONE, 2, &[]), end(NONE, 2)]);
    assert_eq!(
        Axml::parse(&d, &Limits::NONE)
            .unwrap()
            .android_refusal(Platform::api(21)),
        None
    );
}

#[test]
fn no_namespace_is_not_an_empty_namespace() {
    // `indexOfAttribute` with no namespace matches only an attribute
    // without one; string 8 of `strings()` is empty.
    let d = document(&[
        strings(),
        element(NONE, 2, &[(8, 7, NONE, 0x10, 1), (NONE, 7, NONE, 0x10, 2)]),
        end(NONE, 2),
    ]);
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    let root = doc.root().unwrap().unwrap();
    assert_eq!(root.find_name(None, "x").unwrap().value(), Value::Int(2));
    assert_eq!(
        root.find_name(Some(""), "x").unwrap().value(),
        Value::Int(1)
    );
}

#[test]
fn descendants_and_skipped_subtrees() {
    // <manifest><item><name/></item><x/></manifest>
    let d = document(&[
        strings(),
        element(NONE, 2, &[]),
        element(NONE, 5, &[]),
        element(NONE, 3, &[]),
        end(NONE, 3),
        end(NONE, 5),
        element(NONE, 7, &[]),
        end(NONE, 7),
        end(NONE, 2),
    ]);
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    let root = doc.root().unwrap().unwrap();
    let names = |skip: bool| {
        let mut walk = doc.descendants(&root);
        let mut out = Vec::new();
        while let Some(r) = walk.next() {
            let (e, depth) = r.unwrap();
            let name = e.name().unwrap().to_string();
            if skip && name == "item" {
                walk.skip_subtree();
            }
            out.push((name, depth));
        }
        out
    };
    let all = names(false);
    assert_eq!(
        all,
        [("item".into(), 1), ("name".into(), 2), ("x".into(), 1)]
    );
    let skipped = names(true);
    assert_eq!(skipped, [("item".into(), 1), ("x".into(), 1)]);
    // An empty element skips nothing that follows it.
    let mut walk = doc.descendants(&root);
    walk.next();
    walk.next();
    walk.skip_subtree();
    assert_eq!(
        walk.next().unwrap().unwrap().0.name().unwrap().to_string(),
        "x"
    );
    assert!(walk.next().is_none());
}

#[test]
fn audit_records_each_string_fault_as_its_kind() {
    let audit = |d: &[u8]| {
        let doc = Axml::parse(d, &Limits::NONE).unwrap();
        let mut notes = Notes::new(&Limits::NONE);
        doc.audit(&mut notes);
        notes
    };
    let doc = |strings: &[&str]| document(&[pool(strings), element(NONE, 0, &[]), end(NONE, 0)]);
    // Strings 0 manifest, 1 ok, 2 xy: the offsets at 36, the data at 48.
    let clean = doc(&["manifest", "ok", "xy"]);
    assert!(audit(&clean).is_empty());
    let data = 8 + 28 + 4 * 3;
    let offset_of = |d: &[u8], i: usize| {
        data + u32::from_le_bytes(d[36 + 4 * i..40 + 4 * i].try_into().unwrap()) as usize
    };

    // An offset outside the pool.
    let mut d = clean.clone();
    d[40..44].copy_from_slice(&0xffff_u32.to_le_bytes());
    assert_eq!(audit(&d).count(NoteKind::StringOffsetOutside), 1);
    // A UTF-8 length that runs past the pool.
    let mut d = clean.clone();
    let at = offset_of(&d, 1);
    d[at + 1] = 0x7f;
    assert_eq!(audit(&d).count(NoteKind::StringLengthOverrun), 1);
    // Bytes that are not UTF-8.
    let mut d = clean.clone();
    let at = offset_of(&d, 2);
    d[at + 2] = 0xff;
    assert_eq!(audit(&d).count(NoteKind::BadUtf8), 1);
    // A length truncated to 15 bits, recovered at the next NUL candidate.
    let long = "a".repeat(40_000);
    let d = doc(&["manifest", &long]);
    let notes = audit(&d);
    assert_eq!(notes.count(NoteKind::StringLengthRecovered), 1);
    let n = notes
        .iter()
        .find(|n| n.kind == NoteKind::StringLengthRecovered)
        .unwrap();
    assert_eq!((n.declared, n.actual), (1, 40_000));
}
