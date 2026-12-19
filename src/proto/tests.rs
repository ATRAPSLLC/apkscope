use super::*;
use crate::{
    Arsc, Axml, Platform,
    arsc::{Package, PackageChunk},
    error::Error,
    res::value::{TYPE_DYNAMIC_REFERENCE, TYPE_REFERENCE, TYPE_STRING},
};

/// `value` as a varint.
fn varint(mut value: u64) -> Vec<u8> {
    let mut v = Vec::new();
    while value >= 0x80 {
        v.push((value & 0x7f) as u8 | 0x80);
        value >>= 7;
    }
    v.push(value as u8);
    v
}

/// A length-delimited field.
fn ld(number: u32, bytes: &[u8]) -> Vec<u8> {
    let mut v = varint(u64::from(number << 3 | 2));
    v.extend(varint(bytes.len() as u64));
    v.extend_from_slice(bytes);
    v
}

fn vi(number: u32, value: u8) -> Vec<u8> {
    vu(number, u64::from(value))
}

fn attr(ns: &str, name: &str, value: &str, id: Option<u32>, item: Option<Vec<u8>>) -> Vec<u8> {
    let mut a = [
        ld(1, ns.as_bytes()),
        ld(2, name.as_bytes()),
        ld(3, value.as_bytes()),
    ]
    .concat();
    if let Some(id) = id {
        a.extend(vu(5, u64::from(id)));
    }
    if let Some(i) = item {
        a.extend(ld(6, &i));
    }
    ld(4, &a)
}

#[test]
fn xml_tree() {
    let ns = "http://schemas.android.com/apk/res/android";
    let child = ld(
        1,
        &[
            ld(3, b"uses-sdk"),
            attr(
                ns,
                "minSdkVersion",
                "21",
                Some(0x0c),
                Some(ld(7, &vi(6, 21))),
            ),
        ]
        .concat(),
    );
    let text = ld(2, b"hi");
    let root = ld(
        1,
        &[
            ld(1, &[ld(1, b"android"), ld(2, ns.as_bytes())].concat()),
            ld(3, b"manifest"),
            attr("", "package", "p.q", None, Some(ld(2, &ld(1, b"p.q")))),
            attr(
                ns,
                "label",
                "@string/x",
                Some(1),
                Some(ld(1, &[vi(2, 9), ld(3, b"string/x")].concat())),
            ),
            ld(5, &child),
            ld(5, &text),
        ]
        .concat(),
    );
    let doc = XmlNode::parse(&root);
    let e = doc.element().unwrap().unwrap();
    assert_eq!(
        (e.name().unwrap(), e.namespace_uri().unwrap()),
        ("manifest", "")
    );
    assert_eq!(
        e.namespaces().map(|n| n.unwrap()).collect::<Vec<_>>(),
        [("android", ns)]
    );
    let attrs: Vec<_> = e.attributes().map(|a| a.unwrap()).collect();
    assert_eq!(attrs.len(), 2);
    assert_eq!(
        (
            attrs[0].name().unwrap(),
            attrs[0].value().unwrap(),
            attrs[0].resource_id().unwrap()
        ),
        ("package", "p.q", 0)
    );
    assert_eq!(attrs[0].compiled().unwrap(), Some(Item::Str("p.q")));
    assert_eq!(
        attrs[1].compiled().unwrap(),
        Some(Item::Reference {
            attribute: false,
            id: 9,
            name: "string/x"
        })
    );
    assert_eq!(e.find(1).unwrap().unwrap().value().unwrap(), "@string/x");
    assert_eq!(
        e.find_name("", "package")
            .unwrap()
            .unwrap()
            .value()
            .unwrap(),
        "p.q"
    );
    let kids: Vec<_> = e.children().map(|c| c.unwrap()).collect();
    assert_eq!(kids.len(), 2);
    assert_eq!(kids[1].text().unwrap(), Some("hi"));
    let sdk = kids[0].element().unwrap().unwrap();
    assert_eq!(
        sdk.attributes()
            .next()
            .unwrap()
            .unwrap()
            .compiled()
            .unwrap(),
        Some(Item::Primitive(Primitive::IntDecimal(21)))
    );
    // The walk in document order, with depths.
    let walk: Vec<_> = XmlNodeWalk::new(doc.clone(), 8)
        .map(|n| n.unwrap().1)
        .collect();
    assert_eq!(walk, [0, 1, 1]);
    assert_eq!(XmlNodeWalk::new(doc, 0).count(), 1);
}

#[test]
fn table() {
    let entry = ld(
        3,
        &[
            ld(1, &vi(1, 1)),
            ld(2, b"title"),
            ld(
                6,
                &[
                    ld(1, &ld(3, b"de")),
                    ld(2, &ld(4, &ld(2, &ld(1, b"Titel")))),
                ]
                .concat(),
            ),
            ld(6, &ld(2, &ld(5, &ld(2, b"")))),
        ]
        .concat(),
    );
    let ty = ld(3, &[ld(1, &vi(1, 4)), ld(2, b"string"), entry].concat());
    let pkg = ld(2, &[ld(1, &vi(1, 0x7f)), ld(2, b"p.q"), ty].concat());
    let t = ProtoTable::parse(&pkg);
    let p = t.packages().next().unwrap().unwrap();
    assert_eq!((p.id().unwrap(), p.name().unwrap()), (0x7f, "p.q"));
    let ty = p.types().next().unwrap().unwrap();
    assert_eq!((ty.id().unwrap(), ty.name().unwrap()), (4, "string"));
    let e = ty.entries().next().unwrap().unwrap();
    assert_eq!((e.id().unwrap(), e.name().unwrap()), (1, "title"));
    let values: Vec<_> = e.values().map(|v| v.unwrap()).collect();
    assert_eq!(values[0].item().unwrap(), Some(Item::Str("Titel")));
    assert!(values[0].config().unwrap().is_some());
    assert!(!values[0].is_compound().unwrap());
    assert!(values[1].is_compound().unwrap());
    assert_eq!(values[1].item().unwrap(), None);
}

#[test]
fn singular_fields_take_the_last_value() {
    // An attribute whose name and value are each given twice.
    let a = [
        ld(2, b"first"),
        ld(3, b"one"),
        ld(2, b"second"),
        ld(3, b"two"),
    ]
    .concat();
    let e = ld(1, &[ld(3, b"e"), ld(4, &a)].concat());
    let doc = XmlNode::parse(&e);
    let attr = doc
        .element()
        .unwrap()
        .unwrap()
        .attributes()
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(
        (attr.name().unwrap(), attr.value().unwrap()),
        ("second", "two")
    );
}

/// A varint field.
fn vu(number: u32, value: u64) -> Vec<u8> {
    let mut v = varint(u64::from(number << 3));
    v.extend(varint(value));
    v
}

/// An attribute field with a full resource id.
fn attribute(ns: &str, name: &str, value: &str, id: u32, item: Option<Vec<u8>>) -> Vec<u8> {
    let mut a = [
        ld(1, ns.as_bytes()),
        ld(2, name.as_bytes()),
        ld(3, value.as_bytes()),
    ]
    .concat();
    if id != 0 {
        a.extend(vu(5, u64::from(id)));
    }
    if let Some(i) = item {
        a.extend(ld(6, &i));
    }
    ld(4, &a)
}

/// A node field holding an element with `body`, at `line`.
fn element_node(body: &[u8], line: u64) -> Vec<u8> {
    [ld(1, body), ld(3, &vu(1, line))].concat()
}

const ANDROID: &str = "http://schemas.android.com/apk/res/android";
const TOOLS_NS: &str = "http://schemas.android.com/tools";

/// The document the flattening tests share.
fn document() -> Vec<u8> {
    let text = [ld(2, b"  hi  there \n"), ld(3, &vu(1, 4))].concat();
    let blank = [ld(2, b" \n\t "), ld(3, &vu(1, 5))].concat();
    let reference = |id: u32, dynamic: bool| {
        let mut r = vu(2, u64::from(id));
        if dynamic {
            r.extend(ld(5, &vu(1, 1)));
        }
        ld(1, &r)
    };
    let view = element_node(
        &[
            ld(3, b"view"),
            attribute(
                "",
                "style",
                "@style/x",
                0,
                Some(reference(0x7f0f_0001, false)),
            ),
            attribute("", "class", "a.B", 0, None),
            attribute(
                ANDROID,
                "id",
                "@+id/v",
                0x0101_00d0,
                Some(reference(0x7f08_0001, false)),
            ),
            attribute(
                ANDROID,
                "label",
                "@lib:string/x",
                0x0101_0001,
                Some(reference(0x0302_0001, true)),
            ),
            attribute(TOOLS_NS, "ignore", "All", 0, None),
            attribute("", "zeta", "tab\\there\\u0041\\\\ \"q\"", 0, None),
            attribute("", "alpha", "1", 0, None),
            ld(5, &text),
            ld(5, &blank),
        ]
        .concat(),
        3,
    );
    element_node(
        &[
            ld(
                1,
                &[
                    ld(1, b"android"),
                    ld(2, ANDROID.as_bytes()),
                    ld(3, &vu(1, 1)),
                ]
                .concat(),
            ),
            ld(
                1,
                &[
                    ld(1, b"tools"),
                    ld(2, TOOLS_NS.as_bytes()),
                    ld(3, &vu(1, 1)),
                ]
                .concat(),
            ),
            ld(3, b"manifest"),
            attribute(
                ANDROID,
                "versionCode",
                "7",
                0x0101_021b,
                Some(ld(7, &vu(6, 7))),
            ),
            attribute("", "package", "p.q", 0, Some(ld(2, &ld(1, b"p.q")))),
            attribute(
                ANDROID,
                "debuggable",
                "true",
                0x0101_000f,
                Some(ld(7, &vu(8, 1))),
            ),
            ld(5, &view),
        ]
        .concat(),
        2,
    )
}

/// The `aapt2 dump xmltree` listing of `flat`.
fn listing(flat: &[u8]) -> String {
    let mut out = String::new();
    Axml::parse(flat, &Limits::NONE)
        .unwrap()
        .write_xmltree(Platform::LATEST, &mut out)
        .unwrap();
    out
}

/// **A document flattens by aapt2's rules.** The tools namespace and its
/// attributes are dropped; attributes with a resource id come first by id,
/// the rest by namespace and name; an uncompiled value has its escapes
/// resolved and its quotes kept; a text node keeps one space for each
/// trimmed end and a blank one is gone; lines carry over. The start of
/// `<view>` names its `android:id`, `class` and `style` attributes by
/// position, a dynamic reference keeps its type, and the resource map lists
/// the attribute ids in pool order.
#[test]
fn a_document_flattens_by_aapt2s_rules() {
    let doc = document();
    let flat = XmlNode::parse(&doc)
        .flatten(Encoding::Utf8, &Limits::NONE)
        .unwrap();
    let expected = [
        "N: android=http://schemas.android.com/apk/res/android (line=1)",
        "  E: manifest (line=2)",
        "    A: http://schemas.android.com/apk/res/android:debuggable(0x0101000f)=true",
        "    A: http://schemas.android.com/apk/res/android:versionCode(0x0101021b)=7",
        "    A: package=\"p.q\" (Raw: \"p.q\")",
        "      E: view (line=3)",
        "        A: http://schemas.android.com/apk/res/android:label(0x01010001)=@0x03020001",
        "        A: http://schemas.android.com/apk/res/android:id(0x010100d0)=@0x7f080001",
        "        A: alpha=\"1\" (Raw: \"1\")",
        "        A: class=\"a.B\" (Raw: \"a.B\")",
        "        A: style=@0x7f0f0001",
        "        A: zeta=\"tab\there\u{41}\\ \"q\"\" (Raw: \"tab\there\u{41}\\ \"q\"\")",
        "          T: ' hi  there '",
    ];
    assert_eq!(listing(&flat).lines().collect::<Vec<_>>(), expected);

    let axml = Axml::parse(&flat, &Limits::NONE).unwrap();
    let root = axml.root().unwrap().unwrap();
    assert_eq!(
        (
            root.ext.id_index(),
            root.ext.class_index(),
            root.ext.style_index()
        ),
        (0, 0, 0)
    );
    let view = axml.children(&root).next().unwrap().unwrap();
    assert_eq!(
        (
            view.ext.id_index(),
            view.ext.class_index(),
            view.ext.style_index()
        ),
        (2, 4, 5)
    );
    let kinds: Vec<u8> = view
        .attributes()
        .map(|a| a.unwrap().typed().data_type())
        .collect();
    assert_eq!(
        kinds,
        [
            TYPE_DYNAMIC_REFERENCE,
            TYPE_REFERENCE,
            TYPE_STRING,
            TYPE_STRING,
            TYPE_REFERENCE,
            TYPE_STRING
        ]
    );
    let ids: Vec<u32> = (0..axml.resource_map().len())
        .map(|i| axml.resource_map().get(i as u32).unwrap().0)
        .collect();
    assert_eq!(ids, [0x0101_0001, 0x0101_000f, 0x0101_00d0, 0x0101_021b]);
}

/// **The pool's encoding changes no string.** A manifest's pool is
/// UTF-16, other documents' UTF-8; both list alike.
#[test]
fn either_pool_encoding_lists_alike() {
    let doc = document();
    let utf8 = XmlNode::parse(&doc)
        .flatten(Encoding::Utf8, &Limits::NONE)
        .unwrap();
    let utf16 = XmlNode::parse(&doc)
        .flatten(Encoding::Utf16, &Limits::NONE)
        .unwrap();
    assert_ne!(utf8, utf16);
    assert_eq!(listing(&utf8), listing(&utf16));
}

/// **Flattening stops at the walk's bounds.** Past the depth or the node
/// count of its limits the document is refused, and a node that is no
/// element is no document.
#[test]
fn flattening_is_bounded_and_needs_an_element() {
    let doc = document();
    let shallow = Limits {
        xml_depth: 1,
        ..Limits::NONE
    };
    assert!(matches!(
        XmlNode::parse(&doc).flatten(Encoding::Utf8, &shallow),
        Err(Error::LimitExceeded {
            what: "xml_depth",
            ..
        })
    ));
    let few = Limits {
        xml_nodes: 3,
        ..Limits::NONE
    };
    assert!(matches!(
        XmlNode::parse(&doc).flatten(Encoding::Utf8, &few),
        Err(Error::LimitExceeded {
            what: "xml_nodes",
            ..
        })
    ));
    let enough = Limits {
        xml_depth: 2,
        xml_nodes: 4,
        ..Limits::NONE
    };
    assert!(
        XmlNode::parse(&doc)
            .flatten(Encoding::Utf8, &enough)
            .is_ok()
    );
    let text = ld(2, b"hi");
    assert!(matches!(
        XmlNode::parse(&text).flatten(Encoding::Utf8, &Limits::NONE),
        Err(Error::NotFound { .. })
    ));
}

/// The qualifiers of the configuration of a `ConfigValue` whose
/// `Configuration` holds `fields`.
fn qualifiers(fields: &[Vec<u8>]) -> String {
    let value = ld(1, &fields.concat());
    let mut out = String::new();
    ProtoConfigValue {
        fields: Fields::of(&value),
    }
    .configuration()
    .unwrap()
    .write_qualifiers(&mut out)
    .unwrap();
    out
}

/// **A configuration reads as aapt2 reads it.** Every qualifier and every
/// value of its enumerations sets the configuration's field, the two-way
/// ones (long, round, wide colour gamut, HDR, night) to the bit each
/// means; a value aapt2 does not know leaves the field unset.
#[test]
fn configurations_read_as_aapt2_reads_them() {
    let all = |values: [u64; 13]| -> Vec<Vec<u8>> {
        let [
            layout_dir,
            size,
            long,
            round,
            wide,
            hdr,
            orientation,
            ui,
            night,
            touch,
            keys,
            keyboard,
            nav,
        ] = values;
        [
            (4, layout_dir),
            (10, size),
            (11, long),
            (12, round),
            (13, wide),
            (14, hdr),
            (15, orientation),
            (16, ui),
            (17, night),
            (19, touch),
            (20, keys),
            (21, keyboard),
            (22, nav),
        ]
        .into_iter()
        .map(|(number, value)| vu(number, value))
        .collect()
    };
    let mut first = all([2, 4, 1, 1, 1, 1, 2, 6, 1, 3, 2, 2, 2]);
    first.extend([
        vu(1, 310),
        vu(2, 4),
        ld(3, b"en-US"),
        vu(9, 600),
        vu(7, 720),
        vu(8, 1024),
        vu(18, 320),
        vu(23, 2),
        vu(5, 1920),
        vu(6, 1080),
        vu(24, 26),
    ]);
    assert_eq!(
        qualifiers(&first),
        "mcc310-mnc4-en-rUS-ldrtl-sw600dp-w720dp-h1024dp-xlarge-long-round-widecg-highdr-land-watch-night-xhdpi-finger-keyshidden-qwerty-navhidden-dpad-1920x1080-v26"
    );
    let mut second = all([1, 1, 2, 2, 2, 2, 1, 2, 2, 1, 1, 1, 1]);
    second.push(vu(23, 1));
    assert_eq!(
        qualifiers(&second),
        "ldltr-small-notlong-notround-nowidecg-lowdr-port-desk-notnight-notouch-keysexposed-nokeys-navexposed-nonav"
    );
    let mut third = all([0, 3, 0, 0, 0, 0, 3, 7, 0, 2, 3, 3, 0]);
    third.extend([vu(23, 3), vu(26, 2)]);
    assert_eq!(
        qualifiers(&third),
        "feminine-large-square-vrheadset-stylus-keyssoft-12key-trackball"
    );
    assert_eq!(qualifiers(&all([9; 13])), "");
    assert_eq!(
        qualifiers(&[vu(23, 4), vu(16, 4), vu(10, 2)]),
        "normal-television-wheel"
    );
}

/// **Flattening enforces `inflate_bytes` and ignores invalid non-zero attr ids
/// in `XML_RESOURCE_MAP`.**
#[test]
fn flatten_bounds_bytes_and_ignores_invalid_attr_ids() {
    let doc = document();
    let tiny = Limits {
        inflate_bytes: 16,
        ..Limits::NONE
    };
    assert!(matches!(
        XmlNode::parse(&doc).flatten(Encoding::Utf8, &tiny),
        Err(Error::LimitExceeded {
            what: "inflate_bytes",
            ..
        })
    ));

    let ns = "http://schemas.android.com/apk/res/android";
    let root = ld(
        1,
        &[
            ld(3, b"item"),
            attr(ns, "bad", "x", Some(0x0001_0001), None),
            attr(ns, "name", "y", Some(0x0101_0003), None),
        ]
        .concat(),
    );
    let flat = XmlNode::parse(&root)
        .flatten(Encoding::Utf8, &Limits::NONE)
        .unwrap();
    let axml = Axml::parse(&flat, &Limits::NONE).unwrap();
    let map = axml.resource_map();
    assert_eq!(map.len(), 1);
    assert_eq!(map.get(0).map(|id| id.0), Some(0x0101_0003));
}

/// **Shared-library packages (`id == 0`) write a single `0 -> name` library
/// entry without leaking to later packages or colliding with one another.**
#[test]
fn shared_library_packages_flatten_without_duplicate_or_leak() {
    let string_entry = |entry_id: u64, name: &[u8], val: &[u8]| {
        let item = ld(2, &ld(1, val));
        let value = ld(4, &item);
        let cfg_val = ld(2, &value);
        let entry = [ld(1, &vu(1, entry_id)), ld(2, name), ld(6, &cfg_val)].concat();
        [ld(1, &vu(1, 1)), ld(2, b"string"), ld(3, &entry)].concat()
    };
    let pkg = |pkg_id: u64, name: &[u8], kind: &[u8]| {
        [ld(1, &vu(1, pkg_id)), ld(2, name), ld(3, kind)].concat()
    };
    let table_bytes = [
        ld(2, &pkg(0, b"org.lib.one", &string_entry(0, b"a", b"one"))),
        ld(2, &pkg(0, b"org.lib.two", &string_entry(0, b"b", b"two"))),
        ld(2, &pkg(0x7f, b"org.app", &string_entry(0, b"c", b"app"))),
    ]
    .concat();
    let flat = ProtoTable::parse(&table_bytes)
        .flatten(&Limits::NONE)
        .unwrap();
    let arsc = Arsc::parse(&flat, &Limits::NONE).unwrap();
    let libs_of = |pkg: &Package<'_>| -> Vec<(u32, String)> {
        pkg.chunks()
            .filter_map(|chunk| match chunk {
                PackageChunk::Library(lib) => Some(lib),
                _ => None,
            })
            .flat_map(|lib| {
                lib.entries()
                    .map(|(id, name)| (id, name.to_string()))
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    let packages: Vec<_> = arsc.packages().collect();
    assert_eq!(packages.len(), 3);
    assert_eq!(libs_of(&packages[0]), vec![(0, "org.lib.one".to_owned())]);
    assert_eq!(libs_of(&packages[1]), vec![(0, "org.lib.two".to_owned())]);
    assert_eq!(libs_of(&packages[2]), Vec::new());
}
