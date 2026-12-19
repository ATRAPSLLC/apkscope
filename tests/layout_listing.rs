//! Layouts against aapt2 (`tests/samples/layout/`): every layout file the
//! table names, its variants included, read under the configuration of the
//! entry naming it; each element's tag and class, id, style, include target
//! and layout size equal the values `aapt2 dump xmltree` lists for it; ids,
//! styles and layouts are named as `aapt2 dump resources` names them;
//! references resolve to the values it lists, per configuration.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items
)]

use std::{collections::BTreeMap, env, fs, path::PathBuf};

use apkscope::{
    Apk, Arsc, Axml, Limits,
    arsc::config::Config,
    layout::{Layout, Size, View, ViewKind},
    manifest::{TableResolver, Typed},
    res::value::ResId,
};

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/samples/layout")
}

fn entry(apk: &Apk<'_>, name: &str) -> Vec<u8> {
    let e = apk.zip().by_name(name.as_bytes()).unwrap();
    let mut scratch = Vec::new();
    apk.read(&e, &mut scratch, &Limits::NONE)
        .unwrap()
        .data
        .to_vec()
}

/// `resource 0x... type/name` lines of the resource listing.
fn names() -> BTreeMap<u32, String> {
    fs::read_to_string(dir().join("layout.apk.resources.txt"))
        .unwrap()
        .lines()
        .filter_map(|l| {
            let rest = l.trim().strip_prefix("resource 0x")?;
            let (id, name) = rest.split_once(' ')?;
            Some((u32::from_str_radix(id, 16).unwrap(), name.to_owned()))
        })
        .collect()
}

/// The values of resource `name` the resource listing states, by the
/// qualifiers of each configuration (`""` the default, `land`).
fn listed_values(name: &str) -> BTreeMap<String, String> {
    let text = fs::read_to_string(dir().join("layout.apk.resources.txt")).unwrap();
    let mut lines = text
        .lines()
        .skip_while(|l| !l.trim().ends_with(&format!(" {name}")));
    lines.next().unwrap();
    lines
        .take_while(|l| l.trim().starts_with('('))
        .map(|l| {
            let (qualifiers, value) = l.trim()[1..].split_once(") ").unwrap();
            (qualifiers.to_owned(), value.to_owned())
        })
        .collect()
}

/// The units of a dimension, by `COMPLEX_UNIT_*`, as aapt2 lists them.
const UNITS: [&str; 6] = ["px", "dp", "sp", "pt", "in", "mm"];

/// The elements of the xmltree listing of the file at `path`: tag and
/// attributes (name, value).
fn elements(path: &str) -> Vec<(String, Vec<(String, String)>)> {
    let text = fs::read_to_string(
        dir().join(format!("layout.apk@{}.xmltree.txt", path.replace('/', "@"))),
    )
    .unwrap();
    let mut out: Vec<(String, Vec<(String, String)>)> = Vec::new();
    for l in text.lines() {
        let l = l.trim();
        if let Some(rest) = l.strip_prefix("E: ") {
            out.push((rest.split(' ').next().unwrap().to_owned(), Vec::new()));
        } else if let Some(rest) = l.strip_prefix("A: ") {
            let (name, value) = rest.split_once('=').unwrap();
            let name = name.rsplit(':').next().unwrap();
            let name = name.split('(').next().unwrap().to_owned();
            out.last_mut().unwrap().1.push((name, value.to_owned()));
        }
    }
    out
}

/// The views in document order.
fn walk<'x, 'a>(root: View<'x, 'a>) -> Vec<View<'x, 'a>> {
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(v) = stack.pop() {
        out.push(v);
        let mut kids: Vec<_> = v.children().map(|c| c.unwrap()).collect();
        kids.reverse();
        stack.extend(kids);
    }
    out
}

fn text(t: Typed<'_>) -> String {
    let mut s = String::new();
    t.get_string().write(&mut s).unwrap();
    s
}

#[test]
fn layouts_equal_aapt2() {
    let data = fs::read(dir().join("layout.apk")).unwrap();
    let apk = Apk::parse(&data, &Limits::NONE).unwrap();
    let table_bytes = entry(&apk, "resources.arsc");
    let arsc = Arsc::parse(&table_bytes, &Limits::NONE).unwrap();
    let names = names();
    let name_of = |id: ResId| {
        let mut s = String::new();
        assert!(arsc.write_resource_name(id, &mut s).unwrap());
        let (pkg, rest) = s.split_once(':').unwrap();
        assert_eq!(pkg, "org.dexscope.layout");
        rest.to_owned()
    };
    let gaps = listed_values("dimen/gap");
    let mut compared = 0;
    let mut files = Vec::new();
    for file in arsc.files() {
        if file.type_name.is_some_and(|t| t.eq_str("layout")) {
            files.push((file.resource, file.path.to_string(), file.config.config()));
        }
    }
    // In the table's order: each type chunk's entries, the default
    // configuration's chunk first.
    let paths: Vec<&str> = files.iter().map(|(_, path, _)| path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "res/layout/form.xml",
            "res/layout/main.xml",
            "res/layout/row.xml",
            "res/layout-land/main.xml",
            "res/layout-xhdpi-v4/row.xml",
        ]
    );
    for (resource, path, default) in &files {
        let default = *default;
        let german = default.with_locale("de", None);
        // The runtime opens this file for its resource under its own
        // configuration.
        let opened = arsc.resolve(*resource, &default).unwrap().unwrap();
        let opened_path = arsc
            .strings()
            .unwrap()
            .lookup(opened.value().unwrap().data)
            .unwrap()
            .to_string();
        assert_eq!(&opened_path, path);
        let mut qualifiers = String::new();
        default.write_qualifiers(&mut qualifiers).unwrap();
        let layout = name_of(*resource);
        let bytes = entry(&apk, path);
        let doc = Axml::parse(&bytes, &Limits::NONE).unwrap();
        let views = walk(Layout::new(&doc).unwrap().root());
        let want = elements(path);
        assert_eq!(views.len(), want.len(), "{path}");
        for (v, (tag, attrs)) in views.iter().zip(&want) {
            assert_eq!(v.tag().unwrap().to_string(), *tag);
            let attr = |n: &str| attrs.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
            let mut class = String::new();
            v.write_class_name(&mut class).unwrap();
            match attr("class") {
                Some(c) => assert!(c.starts_with(&format!("\"{class}\""))),
                None if v.kind() == ViewKind::View => assert_eq!(&class, tag),
                None => {}
            }
            assert_eq!(v.is_unqualified(), !class.contains('.'));
            if let Some(id) = attr("id") {
                let r = v.id().unwrap();
                assert_eq!(format!("@0x{:08x}", r.0), id);
                assert_eq!(name_of(r), names[&r.0]);
                compared += 1;
            }
            if let Some(style) = attr("style") {
                let s = v.style().unwrap();
                assert_eq!(format!("@0x{:08x}", s.0), style);
                assert_eq!(name_of(s), "style/Title");
                compared += 1;
            }
            if let Some(target) = attr("layout") {
                let t = v.include_target().unwrap();
                assert_eq!(format!("@0x{:08x}", t.0), target);
                assert_eq!(name_of(t), "layout/row");
                compared += 1;
            }
            for (n, getter) in [("layout_width", true), ("layout_height", false)] {
                let Some(listed) = attr(n) else { continue };
                let resolver = TableResolver {
                    table: &arsc,
                    config: &default,
                };
                let size = if getter {
                    v.width(&resolver).unwrap()
                } else {
                    v.height(&resolver).unwrap()
                };
                match listed {
                    "-1" => assert_eq!(size, Size::MatchParent),
                    "-2" => assert_eq!(size, Size::WrapContent),
                    d if !d.starts_with('@') => {
                        let Size::Dimension(c) = size else {
                            panic!("{d}")
                        };
                        let unit = UNITS[usize::from(c.unit())];
                        assert_eq!(format!("{:.6}{unit}", c.value()), d);
                    }
                    r => {
                        // A reference: resolved to the listed dimension.
                        let id = u32::from_str_radix(r.trim_start_matches("@0x"), 16).unwrap();
                        assert_eq!(names[&id], "dimen/field_height");
                        let Size::Dimension(c) = size else {
                            panic!("{r}")
                        };
                        assert_eq!(format!("{:.6}dp", c.value()), "48.000000dp");
                    }
                }
                compared += 1;
            }
        }
        // Text through the table, per configuration.
        for v in &views {
            if v.tag().unwrap().to_string() == "TextView"
                && v.id().map(|i| names[&i.0].as_str()) == Some("id/title")
            {
                assert_eq!(
                    text(
                        v.get(
                            "text",
                            &TableResolver {
                                table: &arsc,
                                config: &default
                            }
                        )
                        .unwrap()
                    ),
                    "Layout title"
                );
                assert_eq!(
                    text(
                        v.get(
                            "text",
                            &TableResolver {
                                table: &arsc,
                                config: &german
                            }
                        )
                        .unwrap()
                    ),
                    "Titel"
                );
                compared += 2;
            }
            if v.tag().unwrap().to_string() == "EditText" && path == "res/layout/main.xml" {
                assert_eq!(
                    text(
                        v.get(
                            "text",
                            &TableResolver {
                                table: &arsc,
                                config: &default
                            }
                        )
                        .unwrap()
                    ),
                    "literal text"
                );
                assert_eq!(
                    text(
                        v.get(
                            "hint",
                            &TableResolver {
                                table: &arsc,
                                config: &german
                            }
                        )
                        .unwrap()
                    ),
                    "Your name"
                );
                compared += 2;
            }
        }
        if layout == "layout/row" {
            assert_eq!(Layout::new(&doc).unwrap().root().kind(), ViewKind::Merge);
        }
        // A reference resolves under the file's configuration: the landscape
        // file's padding is the landscape gap.
        if layout == "layout/main" {
            let padding = views[0]
                .get(
                    "padding",
                    &TableResolver {
                        table: &arsc,
                        config: &default,
                    },
                )
                .unwrap();
            let c = apkscope::res::value::Complex(padding.data);
            let unit = UNITS[usize::from(c.unit())];
            assert_eq!(
                format!("{:.6}{unit}", c.value()),
                gaps[&qualifiers],
                "{path}"
            );
            compared += 1;
        }
    }
    assert!(compared >= 40, "{compared}");
}

#[test]
#[ignore = "reads APKSCOPE_REAL_APK"]
fn real_layouts_walk() {
    let Ok(path) = env::var("APKSCOPE_REAL_APK") else {
        return;
    };
    let data = fs::read(&path).unwrap();
    let apk = Apk::parse(&data, &Limits::NONE).unwrap();
    let table_bytes = entry(&apk, "resources.arsc");
    let arsc = Arsc::parse(&table_bytes, &Limits::NONE).unwrap();
    let config = Config::default();
    let resolver = TableResolver {
        table: &arsc,
        config: &config,
    };
    let (mut layouts, mut views, mut named) = (0, 0, 0);
    for e in apk.zip().entries() {
        let name = String::from_utf8_lossy(e.name()).to_string();
        if !name.starts_with("res/layout") || !name.ends_with(".xml") {
            continue;
        }
        let mut scratch = Vec::new();
        let bytes = apk
            .read(&e, &mut scratch, &Limits::NONE)
            .unwrap()
            .data
            .to_vec();
        let doc = Axml::parse(&bytes, &Limits::NONE).unwrap();
        let Ok(layout) = Layout::new(&doc) else {
            continue;
        };
        layouts += 1;
        for v in walk(layout.root()) {
            views += 1;
            let mut class = String::new();
            v.write_class_name(&mut class).unwrap();
            if let Some(id) = v.id() {
                let mut s = String::new();
                if arsc.write_resource_name(id, &mut s).unwrap() {
                    named += 1;
                }
            }
            v.width(&resolver).unwrap();
            v.height(&resolver).unwrap();
            let _ = (v.style(), v.include_target());
        }
    }
    println!("{path}: {layouts} layouts, {views} views, {named} ids named");
    assert!(layouts > 0);
}
