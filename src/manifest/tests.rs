use super::*;
use crate::{
    Apk, Limits,
    arsc::{Arsc, config::Config},
    res::{
        pool::UTF8_FLAG,
        value::{TYPE_INT_HEX, Value},
    },
};

fn entry_bytes(apk: &str, entry: &str) -> Vec<u8> {
    let path = format!("{}/tests/samples/{apk}", env!("CARGO_MANIFEST_DIR"));
    let data = std::fs::read(path).unwrap();
    let apk = Apk::parse(&data, &Limits::NONE).unwrap();
    let e = apk.zip().by_name(entry.as_bytes()).unwrap();
    let mut scratch = Vec::new();
    apk.read(&e, &mut scratch, &Limits::NONE)
        .unwrap()
        .data
        .to_vec()
}

fn text(a: Option<Attribute<'_>>) -> String {
    let mut s = String::new();
    write_lite_string(&a.unwrap(), &mut s).unwrap();
    s
}

fn class(c: &Component<'_, '_>) -> String {
    let mut s = String::new();
    c.write_class_name(&NoTable, &mut s).unwrap();
    s
}

fn get(t: Typed<'_>) -> String {
    let mut s = String::new();
    t.get_string().write(&mut s).unwrap();
    s
}

#[test]
fn fixture_manifest_reads_as_the_platform() {
    let bytes = entry_bytes("axml/axml.apk", "AndroidManifest.xml");
    let table = entry_bytes("axml/axml.apk", "resources.arsc");
    let doc = Axml::parse(&bytes, &Limits::NONE).unwrap();
    let arsc = Arsc::parse(&table, &Limits::NONE).unwrap();
    let config = Config::default();
    let table = TableResolver {
        table: &arsc,
        config: &config,
    };
    let m = Manifest::new(&doc).unwrap();
    assert_eq!(text(m.package()), "org.dexscope.axml");
    assert!(m.split().is_none());
    let item = m.item();
    assert_eq!(
        item.get(attr::VERSION_CODE, &NoTable)
            .unwrap()
            .get_integer(),
        Read::Value(70000)
    );
    assert_eq!(
        lite_int(m.lite_attribute("versionCode").as_ref()),
        Read::Value(70000)
    );
    assert_eq!(
        get(item.get(attr::VERSION_NAME, &NoTable).unwrap()),
        "2.5 été"
    );
    assert_eq!(
        item.get(attr::COMPILE_SDK_VERSION, &NoTable)
            .unwrap()
            .get_integer(),
        Read::Value(36)
    );
    assert_eq!(text(m.platform_build_version_code()), "36");
    assert_eq!(text(m.platform_build_version_name()), "16");
    assert_eq!(
        (
            m.min_sdk(&NoTable).unwrap(),
            m.target_sdk(&NoTable).unwrap()
        ),
        (Some(21), Some(36))
    );
    let perms: Vec<String> = m
        .uses_permissions()
        .map(|p| text(p.unwrap().name()))
        .collect();
    assert_eq!(
        perms,
        ["android.permission.INTERNET", "android.permission.CAMERA"]
    );
    assert_eq!(m.uses_features().count(), 2);
    let app = m.application().unwrap().unwrap();
    // The label is a reference: unresolved without a table, a string with.
    let label = app.item.get(attr::LABEL, &NoTable).unwrap();
    assert_eq!(label.data_type, crate::res::value::TYPE_REFERENCE);
    assert!(get(label).starts_with('@'));
    let label = app.item.get(attr::LABEL, &table).unwrap();
    assert_eq!(label.data_type, TYPE_STRING);
    assert!(!get(label).is_empty());
    assert_eq!(
        app.item
            .get(attr::HAS_CODE, &NoTable)
            .unwrap()
            .get_boolean(),
        Read::Value(false)
    );
    assert_eq!(
        app.item
            .get(attr::ALLOW_BACKUP, &NoTable)
            .unwrap()
            .get_boolean(),
        Read::Value(false)
    );
    assert_eq!(
        app.item
            .get(attr::DEBUGGABLE, &NoTable)
            .unwrap()
            .get_boolean(),
        Read::Default
    );
    let comps: Vec<_> = app.components().map(|c| c.unwrap()).collect();
    assert_eq!(comps.len(), 1);
    let main = comps[0];
    assert_eq!(
        (main.kind(), class(&main)),
        (ComponentKind::Activity, "org.dexscope.axml.Main".into())
    );
    let exported = main.exported(Platform::LATEST, &NoTable).unwrap();
    assert_eq!(
        (
            exported.declared,
            exported.intent_filters,
            exported.effective
        ),
        (true, 1, true)
    );
    let filter = main.intent_filters().next().unwrap().unwrap();
    assert_eq!(
        filter.item.get(attr::PRIORITY, &NoTable).unwrap().get_int(),
        Read::Value(-5)
    );
    let actions: Vec<String> = filter.actions().map(|a| text(Some(a.unwrap()))).collect();
    let categories: Vec<String> = filter
        .categories()
        .map(|a| text(Some(a.unwrap())))
        .collect();
    assert_eq!(actions, ["android.intent.action.MAIN"]);
    assert_eq!(categories, ["android.intent.category.LAUNCHER"]);
    let data = filter.data().next().unwrap().unwrap();
    assert_eq!(text(data.attribute(attr::SCHEME)), "https");
    assert_eq!(text(data.attribute(attr::HOST)), "dexscope.org");
    assert_eq!(app.item.meta_data().count(), 11);
    let meta: Vec<_> = app.item.meta_data().map(|m| m.unwrap()).collect();
    assert_eq!(
        meta[0].attribute(attr::VALUE).unwrap().value(),
        Value::Float(1.5)
    );
    for api in [21, 29, 30, 31, 37] {
        assert_eq!(
            m.android_refusal(Platform::api(api), &table).unwrap(),
            None,
            "{api}"
        );
    }
    // Names of framework attributes.
    assert_eq!(
        attribute_name(ResId(attr::VERSION_CODE)),
        Some("versionCode")
    );
    assert_eq!(FrameworkNames.name(ResId(0x0101_0003)), Some("name"));
    assert_eq!(attribute_name(ResId(0x7f01_0000)), None);
    assert!(
        styleable("AndroidManifestActivity")
            .unwrap()
            .contains(&attr::EXPORTED)
    );
}

#[test]
fn blanked_names_read_by_id_but_not_by_name() {
    // The tampered manifest whose string "name" is empty: every attribute
    // read by id reads the same; action and category names, read by name,
    // are gone, so every release refuses it.
    let bytes = entry_bytes("axml/tamper.apk", "tamper/blank-name.xml");
    let doc = Axml::parse(&bytes, &Limits::NONE).unwrap();
    let m = Manifest::new(&doc).unwrap();
    assert_eq!(text(m.package()), "org.dexscope.axml");
    let perms: Vec<String> = m
        .uses_permissions()
        .map(|p| text(p.unwrap().name()))
        .collect();
    assert_eq!(
        perms,
        ["android.permission.INTERNET", "android.permission.CAMERA"]
    );
    let app = m.application().unwrap().unwrap();
    let main = app.components().next().unwrap().unwrap();
    assert_eq!(class(&main), "org.dexscope.axml.Main");
    let filter = main.intent_filters().next().unwrap().unwrap();
    assert_eq!(filter.actions().count(), 0);
    assert_eq!(filter.categories().count(), 0);
    for api in [21, 30, 37] {
        assert!(matches!(
            m.android_refusal(Platform::api(api), &NoTable).unwrap(),
            Some(ManifestRefusal::NoActionName { .. })
        ));
    }
}

/// A UTF-8 pool chunk.
fn pool(strings: &[&str]) -> Vec<u8> {
    let len = |n: usize| -> Vec<u8> {
        if n < 0x80 {
            vec![n as u8]
        } else {
            vec![0x80 | (n >> 8) as u8, n as u8]
        }
    };
    let mut data = Vec::new();
    let mut offsets = Vec::new();
    for s in strings {
        offsets.push(data.len() as u32);
        data.extend(len(s.chars().count()));
        data.extend(len(s.len()));
        data.extend_from_slice(s.as_bytes());
        data.push(0);
    }
    while data.len() % 4 != 0 {
        data.push(0);
    }
    let start = 28 + 4 * strings.len();
    let mut d = Vec::new();
    for v in [1_u16, 28] {
        d.extend_from_slice(&v.to_le_bytes());
    }
    for v in [
        (start + data.len()) as u32,
        strings.len() as u32,
        0,
        UTF8_FLAG,
        start as u32,
        0,
    ] {
        d.extend_from_slice(&v.to_le_bytes());
    }
    for o in offsets {
        d.extend_from_slice(&o.to_le_bytes());
    }
    d.extend_from_slice(&data);
    d
}

const NONE: u32 = 0xffff_ffff;
/// Strings of the crafted documents; a test's own strings follow, from
/// index 32.
const STRINGS: [&str; 32] = [
    "android",
    ANDROID_NS,
    "manifest",
    "package",
    "p.q",
    "versionCode",
    "versionName",
    "1.0",
    "uses-sdk",
    "targetSdkVersion",
    "application",
    "activity",
    "name",
    ".A",
    "intent-filter",
    "provider",
    "exported",
    "minSdkVersion",
    "action",
    "category",
    "",
    "instrumentation",
    "sharedUserId",
    "split",
    "a.MAIN",
    "Tiramisu",
    "CinnamonBun",
    "data",
    "meta-data",
    "bad name",
    "service",
    "foo",
];
/// Resource ids by string index (the resource map).
const MAP: [u32; 23] = [
    0,
    0,
    0,
    0,
    0,
    attr::VERSION_CODE,
    attr::VERSION_NAME,
    0,
    0,
    attr::TARGET_SDK_VERSION,
    0,
    0,
    attr::NAME,
    0,
    0,
    0,
    attr::EXPORTED,
    attr::MIN_SDK_VERSION,
    0,
    0,
    0,
    0,
    attr::SHARED_USER_ID,
];
/// String indices.
const PACKAGE: u32 = 3;
const USES_SDK: u32 = 8;
const APPLICATION: u32 = 10;
const ACTIVITY: u32 = 11;
const NAME: u32 = 12;
const FILTER: u32 = 14;
const PROVIDER: u32 = 15;
const EXPORTED: u32 = 16;
const MIN: u32 = 17;
const TARGET: u32 = 9;
const ACTION: u32 = 18;
const CATEGORY: u32 = 19;
const EMPTY: u32 = 20;
const INSTRUMENTATION: u32 = 21;
const SHARED_USER: u32 = 22;
const MAIN: u32 = 24;
const DATA: u32 = 27;
const META: u32 = 28;
const SERVICE: u32 = 30;
const FOO: u32 = 31;
const OWN: u32 = 32;

fn node(t: u16, ext: &[u8]) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&t.to_le_bytes());
    d.extend_from_slice(&16_u16.to_le_bytes());
    d.extend_from_slice(&((16 + ext.len()) as u32).to_le_bytes());
    d.extend_from_slice(&1_u32.to_le_bytes());
    d.extend_from_slice(&NONE.to_le_bytes());
    d.extend_from_slice(ext);
    d
}

/// An element start: name index and attributes (namespace, name, raw,
/// type, data).
fn start(name: u32, attrs: &[(u32, u32, u32, u8, u32)]) -> Vec<u8> {
    let mut ext = Vec::new();
    for v in [NONE, name] {
        ext.extend_from_slice(&v.to_le_bytes());
    }
    for v in [20_u16, 20, attrs.len() as u16, 0, 0, 0] {
        ext.extend_from_slice(&v.to_le_bytes());
    }
    for &(ns, n, raw, t, data) in attrs {
        for v in [ns, n, raw] {
            ext.extend_from_slice(&v.to_le_bytes());
        }
        ext.extend_from_slice(&[8, 0, 0, t]);
        ext.extend_from_slice(&data.to_le_bytes());
    }
    node(0x102, &ext)
}

fn end(name: u32) -> Vec<u8> {
    let mut ext = NONE.to_le_bytes().to_vec();
    ext.extend_from_slice(&name.to_le_bytes());
    node(0x103, &ext)
}

fn document_with(own: &[&str], body: &[Vec<u8>]) -> Vec<u8> {
    let mut map = Vec::new();
    for v in [0x180_u16, 8] {
        map.extend_from_slice(&v.to_le_bytes());
    }
    map.extend_from_slice(&((8 + 4 * MAP.len()) as u32).to_le_bytes());
    for id in MAP {
        map.extend_from_slice(&id.to_le_bytes());
    }
    let mut strings: Vec<&str> = STRINGS.to_vec();
    strings.extend_from_slice(own);
    let mut all = pool(&strings);
    all.extend(map);
    for b in body {
        all.extend_from_slice(b);
    }
    let mut d = Vec::new();
    for v in [3_u16, 8] {
        d.extend_from_slice(&v.to_le_bytes());
    }
    d.extend_from_slice(&((8 + all.len()) as u32).to_le_bytes());
    d.extend(all);
    d
}

fn document(body: &[Vec<u8>]) -> Vec<u8> {
    document_with(&[], body)
}

/// An attribute in the Android namespace: name index, type, data (and the
/// data as raw string when it is a string).
fn a(name: u32, t: u8, data: u32) -> (u32, u32, u32, u8, u32) {
    (1, name, if t == 3 { data } else { NONE }, t, data)
}

/// A string attribute.
fn s(name: u32, index: u32) -> (u32, u32, u32, u8, u32) {
    a(name, 3, index)
}

/// An integer attribute.
fn int(name: u32, v: u32) -> (u32, u32, u32, u8, u32) {
    a(name, 0x10, v)
}

/// `<tag attrs>inner</tag>`.
fn el(tag: u32, attrs: &[(u32, u32, u32, u8, u32)], inner: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut v = vec![start(tag, attrs)];
    v.extend(inner);
    v.push(end(tag));
    v
}

/// `<manifest package=index attrs>` around `inner`, with own strings.
fn manifest_with(
    own: &[&str],
    package: u32,
    attrs: &[(u32, u32, u32, u8, u32)],
    inner: Vec<Vec<u8>>,
) -> Vec<u8> {
    let mut all = vec![(NONE, PACKAGE, package, 3, package)];
    all.extend_from_slice(attrs);
    document_with(own, &el(2, &all, inner))
}

/// `<manifest package="p.q" attrs>` around `inner`.
fn manifest(attrs: &[(u32, u32, u32, u8, u32)], inner: Vec<Vec<u8>>) -> Vec<u8> {
    manifest_with(&[], 4, attrs, inner)
}

/// `<uses-sdk android:targetSdkVersion=sdk/>`.
fn target(sdk: u32) -> Vec<Vec<u8>> {
    el(USES_SDK, &[int(TARGET, sdk)], vec![])
}

/// An activity named ".A" with `exported` as given, around `inner`.
fn activity(exported: Option<bool>, inner: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut attrs = vec![s(NAME, 13)];
    if let Some(e) = exported {
        attrs.insert(0, a(EXPORTED, 0x12, u32::from(e)));
    }
    el(ACTIVITY, &attrs, inner)
}

/// `<intent-filter><action android:name="a.MAIN"/></intent-filter>`.
fn main_filter() -> Vec<Vec<u8>> {
    el(FILTER, &[], el(ACTION, &[s(NAME, MAIN)], vec![]))
}

fn app(inner: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    el(APPLICATION, &[], inner)
}

fn cat(parts: Vec<Vec<Vec<u8>>>) -> Vec<Vec<u8>> {
    parts.into_iter().flatten().collect()
}

fn refusal(d: &[u8], api: u32) -> Option<ManifestRefusal> {
    let doc = Axml::parse(d, &Limits::NONE).unwrap();
    Manifest::new(&doc)
        .unwrap()
        .android_refusal(Platform::api(api), &NoTable)
        .unwrap()
}

#[test]
fn reordered_attributes_hide_what_comes_out_of_order() {
    // versionName (0x0101021c) before versionCode (0x0101021b): the
    // platform, walking ids upwards, passes versionName and misses
    // versionCode; the document holds both.
    let d = manifest(&[s(6, 7), int(5, 9)], vec![]);
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    let m = Manifest::new(&doc).unwrap();
    assert!(m.version_code().is_none());
    assert!(m.root().find(ResId(attr::VERSION_CODE)).is_some());
    assert_eq!(text(m.version_name()), "1.0");
    // The lite parser reads by name and finds it.
    assert_eq!(
        lite_int(m.lite_attribute("versionCode").as_ref()),
        Read::Value(9)
    );
    // In id order both are found.
    let d = manifest(&[int(5, 9), s(6, 7)], vec![]);
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    let m = Manifest::new(&doc).unwrap();
    assert_eq!(
        m.item()
            .get(attr::VERSION_CODE, &NoTable)
            .unwrap()
            .get_integer(),
        Read::Value(9)
    );
    assert!(read(&m.root(), &[attr::VERSION_NAME], attr::VERSION_CODE).is_none());
}

#[test]
fn version_code_as_text_fails_the_full_parser() {
    // A version code written as the string "1.0": `getInteger` throws on
    // every release; the lite parser takes its default.
    let d = manifest(&[s(5, 7)], vec![]);
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    let m = Manifest::new(&doc).unwrap();
    let vc = m.item().get(attr::VERSION_CODE, &NoTable).unwrap();
    assert_eq!(vc.get_integer(), Read::Throws);
    assert_eq!(vc.get_int(), Read::Throws);
    assert_eq!(lite_int(m.version_code().as_ref()), Read::Default);
    for api in [21, 37] {
        assert!(matches!(
            refusal(&d, api),
            Some(ManifestRefusal::NotInteger { .. })
        ));
    }
    // The string "7": `getInt` would read it, `getInteger` throws.
    let d = manifest_with(&["7"], 4, &[s(5, OWN)], vec![]);
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    let vc = Manifest::new(&doc)
        .unwrap()
        .item()
        .get(attr::VERSION_CODE, &NoTable)
        .unwrap();
    assert_eq!(
        (vc.get_int(), vc.get_integer()),
        (Read::Value(7), Read::Throws)
    );
    assert!(matches!(
        refusal(&d, 21),
        Some(ManifestRefusal::NotInteger { .. })
    ));
    // As an integer it passes.
    assert_eq!(refusal(&manifest(&[int(5, 3)], vec![]), 21), None);
}

#[test]
fn exported_rules() {
    // Undeclared with an intent filter, targeting 31: refused from 12.
    let d = manifest(
        &[],
        cat(vec![target(31), app(activity(None, main_filter()))]),
    );
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    let m = Manifest::new(&doc).unwrap();
    let c = m
        .application()
        .unwrap()
        .unwrap()
        .components()
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(class(&c), "p.q.A");
    let e = c.exported(Platform::LATEST, &NoTable).unwrap();
    assert_eq!(
        (e.declared, e.intent_filters, e.effective),
        (false, 1, true)
    );
    assert!(matches!(
        refusal(&d, 31),
        Some(ManifestRefusal::MissingExported { .. })
    ));
    assert_eq!(refusal(&d, 30), None);
    // Declared: passes, and is read.
    for declared in [true, false] {
        let d = manifest(
            &[],
            cat(vec![
                target(31),
                app(activity(Some(declared), main_filter())),
            ]),
        );
        assert_eq!(refusal(&d, 37), None);
        let doc = Axml::parse(&d, &Limits::NONE).unwrap();
        let m = Manifest::new(&doc).unwrap();
        let c = m
            .application()
            .unwrap()
            .unwrap()
            .components()
            .next()
            .unwrap()
            .unwrap();
        let e = c.exported(Platform::LATEST, &NoTable).unwrap();
        assert_eq!((e.declared, e.effective), (true, declared));
    }
    // Targeting 30: read as exported, not refused.
    let d = manifest(
        &[],
        cat(vec![target(30), app(activity(None, main_filter()))]),
    );
    assert_eq!(refusal(&d, 37), None);
    // An activity's filter without actions is dropped: no filters, so no
    // refusal; a service keeps it.
    let empty_filter = el(FILTER, &[], vec![]);
    let d = manifest(
        &[],
        cat(vec![target(31), app(activity(None, empty_filter.clone()))]),
    );
    assert_eq!(refusal(&d, 37), None);
    let d = manifest(
        &[],
        cat(vec![
            target(31),
            app(el(SERVICE, &[s(NAME, 13)], empty_filter)),
        ]),
    );
    assert!(matches!(
        refusal(&d, 37),
        Some(ManifestRefusal::MissingExported { .. })
    ));
    // A provider without `exported`: exported below target 17, as set by
    // the `<uses-sdk>` before it.
    let provider = || el(PROVIDER, &[s(NAME, 13)], vec![]);
    for (inner, want) in [
        (cat(vec![target(16), app(provider())]), true),
        (cat(vec![target(17), app(provider())]), false),
        // After the application: not yet in force.
        (cat(vec![app(provider()), target(17)]), true),
    ] {
        let d = manifest(&[], inner);
        let doc = Axml::parse(&d, &Limits::NONE).unwrap();
        let m = Manifest::new(&doc).unwrap();
        let p = m
            .application()
            .unwrap()
            .unwrap()
            .components()
            .next()
            .unwrap()
            .unwrap();
        let e = p.exported(Platform::LATEST, &NoTable).unwrap();
        assert_eq!((p.kind(), e.effective), (ComponentKind::Provider, want));
    }
}

#[test]
fn deferred_rules_wait_for_the_target() {
    let late = |first: Option<u32>, second: u32| {
        let mut parts = Vec::new();
        if let Some(t) = first {
            parts.push(target(t));
        }
        parts.push(app(activity(None, main_filter())));
        parts.push(target(second));
        manifest(&[], cat(parts))
    };
    // The application before `<uses-sdk>`: decided when the target comes.
    assert!(matches!(
        refusal(&late(None, 31), 37),
        Some(ManifestRefusal::MissingExported { .. })
    ));
    assert_eq!(refusal(&late(None, 30), 37), None);
    // Found disabled under target 30, then a later target 31 decides again.
    assert!(matches!(
        refusal(&late(Some(30), 31), 37),
        Some(ManifestRefusal::MissingExported { .. })
    ));
    assert_eq!(refusal(&late(Some(30), 30), 37), None);
    // Without any `<uses-sdk>` no deferred rule applies.
    let d = manifest(&[], app(activity(None, main_filter())));
    assert_eq!(refusal(&d, 37), None);
    // No application, targeting 30: refused from 11; instrumentation is
    // enough.
    let d = manifest(&[], target(30));
    assert_eq!(refusal(&d, 30), Some(ManifestRefusal::MissingApplication));
    assert_eq!(refusal(&d, 29), None);
    assert_eq!(refusal(&manifest(&[], target(29)), 37), None);
    let d = manifest(&[], cat(vec![target(30), el(INSTRUMENTATION, &[], vec![])]));
    assert_eq!(refusal(&d, 37), None);
    // Without uses-sdk: minimum 1, target 0.
    let d = manifest(&[], vec![]);
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    let m = Manifest::new(&doc).unwrap();
    assert_eq!(
        (
            m.min_sdk(&NoTable).unwrap(),
            m.target_sdk(&NoTable).unwrap()
        ),
        (Some(1), Some(0))
    );
    assert_eq!(refusal(&d, 37), None);
}

#[test]
fn action_names() {
    let filter = |inner: Vec<Vec<u8>>| {
        manifest(
            &[],
            cat(vec![
                target(30),
                app(activity(Some(true), el(FILTER, &[], inner))),
            ]),
        )
    };
    // No name: refused everywhere.
    let d = filter(el(CATEGORY, &[], vec![]));
    for api in [21, 29, 30, 37] {
        assert!(
            matches!(refusal(&d, api), Some(ManifestRefusal::NoActionName { .. })),
            "{api}"
        );
    }
    // Empty: deferred from 11, applies above target 29.
    let d = filter(el(ACTION, &[s(NAME, EMPTY)], vec![]));
    assert_eq!(refusal(&d, 29), None);
    assert!(matches!(
        refusal(&d, 30),
        Some(ManifestRefusal::EmptyActionName { .. })
    ));
    let low = manifest(
        &[],
        cat(vec![
            target(29),
            app(activity(
                Some(true),
                el(FILTER, &[], el(ACTION, &[s(NAME, EMPTY)], vec![])),
            )),
        ]),
    );
    assert_eq!(refusal(&low, 37), None);
    // An empty name deferred and disabled, then a nameless one: refused.
    let d = manifest(
        &[],
        cat(vec![
            target(29),
            app(activity(
                Some(true),
                el(
                    FILTER,
                    &[],
                    cat(vec![
                        el(ACTION, &[s(NAME, EMPTY)], vec![]),
                        el(CATEGORY, &[], vec![]),
                    ]),
                ),
            )),
        ]),
    );
    assert!(matches!(
        refusal(&d, 37),
        Some(ManifestRefusal::NoActionName { .. })
    ));
    // Nested inside `<data>`: reached from 11 only; inside an unknown
    // element: never.
    let d = filter(el(DATA, &[], el(ACTION, &[], vec![])));
    assert_eq!(refusal(&d, 29), None);
    assert!(matches!(
        refusal(&d, 30),
        Some(ManifestRefusal::NoActionName { .. })
    ));
    let d = filter(el(FOO, &[], el(ACTION, &[], vec![])));
    assert_eq!(refusal(&d, 37), None);
    let _ = META;
}

#[test]
fn sdk_levels() {
    let uses = |attrs: &[(u32, u32, u32, u8, u32)]| {
        manifest(&[], cat(vec![el(USES_SDK, attrs, vec![]), app(vec![])]))
    };
    // A minimum above the release.
    let d = uses(&[int(MIN, 30)]);
    assert_eq!(refusal(&d, 30), None);
    assert!(matches!(
        refusal(&d, 29),
        Some(ManifestRefusal::OlderSdk { .. })
    ));
    // A codename, refused on every release build.
    let d = uses(&[s(MIN, 25)]);
    assert!(matches!(
        refusal(&d, 21),
        Some(ManifestRefusal::OlderSdk { .. })
    ));
    assert!(matches!(
        refusal(&d, 37),
        Some(ManifestRefusal::OlderSdk { .. })
    ));
    // `CinnamonBun` is Android 17's own level.
    let d = uses(&[s(TARGET, 26)]);
    assert_eq!(refusal(&d, 37), None);
    assert!(matches!(
        refusal(&d, 36),
        Some(ManifestRefusal::OlderSdk { .. })
    ));
    // An empty minimum is a codename to the full parser.
    let d = uses(&[s(MIN, EMPTY)]);
    assert!(matches!(
        refusal(&d, 21),
        Some(ManifestRefusal::OlderSdk { .. })
    ));
    // A hexadecimal minimum: its data to the full parser, the text "0x15"
    // to the lite parser from 11, which takes it for a codename.
    let d = uses(&[a(MIN, TYPE_INT_HEX, 21)]);
    assert_eq!(refusal(&d, 29), None);
    assert!(matches!(
        refusal(&d, 30),
        Some(ManifestRefusal::OlderSdk { .. })
    ));
    // Every `<uses-sdk>` is checked; the last is kept.
    let d = manifest(
        &[],
        cat(vec![
            el(USES_SDK, &[int(MIN, 99)], vec![]),
            target(30),
            app(vec![]),
        ]),
    );
    assert!(matches!(
        refusal(&d, 37),
        Some(ManifestRefusal::OlderSdk { .. })
    ));
    // The levels as computed.
    let lite = |m: Option<&str>| Sdk::lite(None, m.map(|_| Text::Null));
    assert_eq!(
        lite(None),
        Sdk {
            min: SdkLevel::Api(1),
            target: SdkLevel::Api(1)
        }
    );
    assert_eq!(
        Sdk::full(Typed::NULL, Typed::NULL),
        Sdk {
            min: SdkLevel::Api(1),
            target: SdkLevel::Api(1)
        }
    );
}

#[test]
fn package_names() {
    let pkg = |name: &str| manifest_with(&[name], OWN, &[], vec![]);
    assert_eq!(refusal(&pkg("a.b_1.c"), 37), None);
    assert_eq!(refusal(&pkg("android"), 37), None);
    for bad in ["ab", "a.1b", "a.b-c", "a b.c", "_a.b"] {
        assert!(
            matches!(
                refusal(&pkg(bad), 21),
                Some(ManifestRefusal::PackageName { .. })
            ),
            "{bad}"
        );
    }
    // `.` and `..` pass the characters, and fail the file name from 6.
    assert_eq!(refusal(&pkg("."), 22), None);
    assert!(matches!(
        refusal(&pkg("."), 23),
        Some(ManifestRefusal::PackageName { .. })
    ));
    // Past 255 bytes from 6; past 223 characters from 12.
    let long = |n: usize| format!("a.{}", "b".repeat(n - 2));
    assert_eq!(refusal(&pkg(&long(256)), 22), None);
    assert!(matches!(
        refusal(&pkg(&long(256)), 23),
        Some(ManifestRefusal::PackageName { .. })
    ));
    assert_eq!(refusal(&pkg(&long(224)), 30), None);
    assert!(matches!(
        refusal(&pkg(&long(224)), 31),
        Some(ManifestRefusal::PackageName { .. })
    ));
    assert_eq!(refusal(&pkg(&long(223)), 37), None);
    // No package at all.
    let d = document(&el(2, &[], vec![]));
    assert!(matches!(
        refusal(&d, 21),
        Some(ManifestRefusal::PackageName { .. })
    ));
    // A split name needs no `.`, but valid characters.
    let d = manifest_with(&["x-y"], 4, &[(NONE, 23, OWN, 3, OWN)], vec![]);
    assert!(matches!(
        refusal(&d, 21),
        Some(ManifestRefusal::SplitName { .. })
    ));
    let d = manifest_with(&["feature"], 4, &[(NONE, 23, OWN, 3, OWN)], vec![]);
    assert_eq!(refusal(&d, 21), None);
    // A shared user id like a package name; not checked for `android`.
    let d = manifest(&[s(SHARED_USER, 29)], vec![]);
    assert!(matches!(
        refusal(&d, 21),
        Some(ManifestRefusal::SharedUserId { .. })
    ));
    let d = manifest_with(&[], 0, &[s(SHARED_USER, 29)], vec![]);
    assert_eq!(refusal(&d, 21), None);
    // `.` as shared user id: a file name only from 10.
    let d = manifest_with(&["."], 4, &[s(SHARED_USER, OWN)], vec![]);
    assert_eq!(refusal(&d, 28), None);
    assert!(matches!(
        refusal(&d, 29),
        Some(ManifestRefusal::SharedUserId { .. })
    ));
}

#[test]
fn class_names() {
    // ".A" appends to the package; "p.q" stays; "name" gets a dot.
    for (index, want) in [(13, "p.q.A"), (4, "p.q"), (12, "p.q.name")] {
        let d = manifest(&[], app(el(ACTIVITY, &[s(NAME, index)], vec![])));
        let doc = Axml::parse(&d, &Limits::NONE).unwrap();
        let m = Manifest::new(&doc).unwrap();
        let c = m
            .application()
            .unwrap()
            .unwrap()
            .components()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(class(&c), want);
        let mut d = String::new();
        assert!(c.write_class_descriptor(&NoTable, &mut d).unwrap());
        assert_eq!(d, format!("L{};", want.replace('.', "/")));
    }
    // Without a name: nothing.
    let d = manifest(&[], app(el(ACTIVITY, &[], vec![])));
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    let m = Manifest::new(&doc).unwrap();
    let c = m
        .application()
        .unwrap()
        .unwrap()
        .components()
        .next()
        .unwrap()
        .unwrap();
    let mut out = String::new();
    assert!(!c.write_class_descriptor(&NoTable, &mut out).unwrap());
    assert!(!c.write_class_name(&NoTable, &mut out).unwrap());
    assert!(out.is_empty());
    // A second application is listed, and not read.
    let d = manifest(
        &[],
        cat(vec![app(vec![]), el(APPLICATION, &[s(NAME, 13)], vec![])]),
    );
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    let m = Manifest::new(&doc).unwrap();
    assert_eq!(m.applications().count(), 2);
    assert!(
        m.application()
            .unwrap()
            .unwrap()
            .attribute(attr::NAME)
            .is_none()
    );
}

#[test]
fn not_a_manifest() {
    let d = document(&el(APPLICATION, &[], vec![]));
    let doc = Axml::parse(&d, &Limits::NONE).unwrap();
    assert!(matches!(Manifest::new(&doc), Err(Error::NotFound { .. })));
}

#[test]
fn every_class_name_a_manifest_states_is_built_from_the_package() {
    let bytes = entry_bytes("manifest/manifest.apk", "AndroidManifest.xml");
    let doc = Axml::parse(&bytes, &Limits::NONE).unwrap();
    let m = Manifest::new(&doc).unwrap();
    let named = |item: &Item<'_, '_>, id: u32| {
        let mut s = String::new();
        assert!(item.write_class_name(id, &NoTable, &mut s).unwrap());
        s
    };
    let app = m.application().unwrap().unwrap();
    assert_eq!(named(&app.item, attr::NAME), "org.dexscope.manifest.App");
    assert_eq!(
        named(&app.item, attr::APP_COMPONENT_FACTORY),
        "org.dexscope.manifest.Factory"
    );
    let alias = app
        .components()
        .map(|c| c.unwrap())
        .find(|c| c.kind() == ComponentKind::ActivityAlias)
        .unwrap();
    assert_eq!(class(&alias), "org.dexscope.manifest.Shortcut");
    assert_eq!(alias.kind().tag(), "activity-alias");
    let kinds: Vec<&str> = app.components().map(|c| c.unwrap().kind().tag()).collect();
    assert_eq!(
        kinds,
        [
            "activity",
            "activity-alias",
            "service",
            "service",
            "receiver",
            "provider"
        ]
    );
    assert_eq!(
        named(&alias.item, attr::TARGET_ACTIVITY),
        "org.dexscope.manifest.Main"
    );
    let mut d = String::new();
    assert!(
        alias
            .item
            .write_class_descriptor(attr::TARGET_ACTIVITY, &NoTable, &mut d)
            .unwrap()
    );
    assert_eq!(d, "Lorg/dexscope/manifest/Main;");
    let probe = m.instrumentations().next().unwrap().unwrap();
    assert_eq!(named(&probe, attr::NAME), "org.dexscope.manifest.Probe");
    // An attribute the element does not state writes nothing.
    let mut out = String::new();
    assert!(
        !app.item
            .write_class_name(attr::BACKUP_AGENT, &NoTable, &mut out)
            .unwrap()
    );
    assert!(out.is_empty());
}
