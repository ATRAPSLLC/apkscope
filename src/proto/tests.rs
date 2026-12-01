use super::*;

/// A length-delimited field.
fn ld(number: u32, bytes: &[u8]) -> Vec<u8> {
    let mut v = vec![(number << 3 | 2) as u8];
    let mut n = bytes.len();
    while n >= 0x80 {
        v.push((n & 0x7f) as u8 | 0x80);
        n >>= 7;
    }
    v.push(n as u8);
    v.extend_from_slice(bytes);
    v
}

fn vi(number: u32, value: u8) -> Vec<u8> {
    vec![(number << 3) as u8, value]
}

fn attr(ns: &str, name: &str, value: &str, id: Option<u8>, item: Option<Vec<u8>>) -> Vec<u8> {
    let mut a = [
        ld(1, ns.as_bytes()),
        ld(2, name.as_bytes()),
        ld(3, value.as_bytes()),
    ]
    .concat();
    if let Some(id) = id {
        a.extend(vi(5, id));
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
