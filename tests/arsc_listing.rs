//! Every resource table fixture against its recorded `aapt2 dump resources`
//! listing, byte for byte, and its `aapt2 dump badging` labels and icons
//! against the crate's configuration matching.
//!
//! `aapt2` prints its own model of a table (`BinaryResourceParser` into a
//! `ResourceTable`, printed by `Debug::PrintTable`). The model is rebuilt
//! here from the crate's public API alone, with `aapt2`'s rules: type and
//! key pools taken in order, names given to ids within the table, values
//! ordered by configuration, maps read by their type's name. Every byte the
//! listing holds comes from a value the crate read.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items
)]

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    env,
    fmt::Write,
    fs, mem,
    path::{Path, PathBuf},
    slice,
};

use apkscope::{
    Apk, Arsc, Axml, Limits, Notes, Platform, Zip,
    arsc::{
        Config, PackageChunk, TableFault,
        config::CONFIG_LOCALE,
        entry::{
            ATTR_FEW, ATTR_MANY, ATTR_MAX, ATTR_MIN, ATTR_ONE, ATTR_OTHER, ATTR_TWO, ATTR_TYPE,
            ATTR_ZERO,
        },
        types::{SPEC_PUBLIC, SPEC_STAGED_API},
    },
    error::Error,
    proto::ProtoTable,
    res::{
        StringPool,
        value::{
            ResId, StringStyle, TYPE_ATTRIBUTE, TYPE_DYNAMIC_ATTRIBUTE, TYPE_DYNAMIC_REFERENCE,
            TYPE_REFERENCE, TYPE_STRING, write_aapt2,
        },
    },
};

fn samples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/samples")
}

/// Reads the `resources.arsc` of an APK fixture.
fn table_of(path: &Path) -> Vec<u8> {
    let bytes = fs::read(path).unwrap();
    let apk = Apk::parse(&bytes, &Limits::NONE).unwrap();
    let entry = apk.resources_entry().unwrap();
    let mut scratch = Vec::new();
    let read = apk.read(&entry, &mut scratch, &Limits::NONE).unwrap();
    read.data.to_vec()
}

/// One item value as `ParseBinaryResValue` reads it.
#[derive(Debug, Clone)]
struct Item {
    data_type: u8,
    data: u32,
}

/// One value of the model.
#[derive(Debug, Clone)]
enum Value {
    Item(Item),
    Id,
    Style {
        parent: Option<u32>,
        entries: Vec<(u32, Item)>,
    },
    Attr {
        mask: u32,
        symbols: Vec<(u32, u32)>,
    },
    Array(Vec<Item>),
    Plural([Option<Item>; 6]),
}

#[derive(Debug, Default)]
struct EntryModel {
    public: bool,
    staged: bool,
    overlayable: bool,
    staged_id: Option<u32>,
    values: Vec<(Config, Value)>,
}

/// The model of one package.
struct Model {
    name: String,
    id: u8,
    /// (type name, type id) -> (entry name, entry id) -> entry.
    entries: BTreeMap<(String, u8), BTreeMap<(String, u32), EntryModel>>,
}

/// Everything `aapt2` knows of a table.
struct Table<'a> {
    pool: Option<StringPool<'a>>,
    names: BTreeMap<u32, (String, String, String)>,
    included: BTreeMap<u8, String>,
    packages: Vec<Model>,
}

fn string(pool: &StringPool<'_>, i: u32) -> String {
    pool.lookup(i).map(|s| s.to_string()).unwrap_or_default()
}

fn build(data: &[u8]) -> Table<'_> {
    let arsc = Arsc::parse(data, &Limits::NONE).unwrap();
    let mut table = Table {
        pool: arsc.strings().copied(),
        names: BTreeMap::new(),
        included: BTreeMap::new(),
        packages: Vec::new(),
    };
    // Spec flags and staged entries pending removal belong to the parser,
    // across package chunks (`entry_type_spec_flags_`,
    // `staged_entries_to_remove_`); package chunks of one name share one
    // package (`FindOrCreatePackage`).
    let mut spec_flags: BTreeMap<u32, u32> = BTreeMap::new();
    let mut to_remove: BTreeSet<(String, u32)> = Default::default();
    for package in arsc.packages() {
        let pkg_name = package.name().to_string();
        let pkg_id = package.id() as u8;
        let mut pools = Vec::new();
        let index = match table.packages.iter().position(|m| m.name == pkg_name) {
            Some(i) => i,
            None => {
                table.packages.push(Model {
                    name: pkg_name.clone(),
                    id: pkg_id,
                    entries: BTreeMap::new(),
                });
                table.packages.len() - 1
            }
        };
        let mut model = mem::replace(
            &mut table.packages[index],
            Model {
                name: String::new(),
                id: 0,
                entries: BTreeMap::new(),
            },
        );
        for chunk in package.chunks() {
            match chunk {
                PackageChunk::Pool(c) => {
                    let mut notes = Notes::new(&Limits::NONE);
                    pools.push(
                        StringPool::parse(
                            data,
                            c.offset(),
                            c.size() as usize,
                            &Limits::NONE,
                            &mut notes,
                        )
                        .unwrap(),
                    );
                }
                PackageChunk::TypeSpec(spec) => {
                    for i in 0..spec.header().entry_count() {
                        let id = (u32::from(pkg_id) << 24) | (u32::from(spec.id()) << 16) | i;
                        spec_flags.insert(id, spec.flags(i).unwrap());
                    }
                }
                PackageChunk::Type(ty) => {
                    let type_name = string(&pools[0], u32::from(ty.id()) - 1);
                    let base = type_name.split('.').next().unwrap();
                    let known = [
                        "anim",
                        "animator",
                        "array",
                        "attr",
                        "^attr-private",
                        "bool",
                        "color",
                        "configVarying",
                        "dimen",
                        "drawable",
                        "font",
                        "fraction",
                        "id",
                        "integer",
                        "interpolator",
                        "layout",
                        "macro",
                        "menu",
                        "mipmap",
                        "navigation",
                        "plurals",
                        "raw",
                        "string",
                        "style",
                        "styleable",
                        "transition",
                        "xml",
                    ];
                    if !known.contains(&base) {
                        continue;
                    }
                    let config = ty.config().config();
                    for (index, entry) in ty.entries() {
                        let entry = entry.unwrap();
                        let name = string(&pools[1], entry.key());
                        let id = (u32::from(pkg_id) << 24)
                            | (u32::from(ty.id()) << 16)
                            | u32::from(index);
                        let value = match entry.map() {
                            Some(map) => {
                                let items: Vec<_> = map.items().map(|i| i.unwrap()).collect();
                                let item = |i: &apkscope::arsc::MapItem<'_>| Item {
                                    data_type: i.value().data_type(),
                                    data: i.value().data(),
                                };
                                let internal =
                                    |k: u32| k & 0xffff_0000 != 0 && k & 0x00ff_0000 == 0;
                                match base {
                                    "style" | "configVarying" => Value::Style {
                                        parent: map.parent().map(|p| p.0),
                                        entries: items
                                            .iter()
                                            .filter(|i| !internal(i.name().0))
                                            .map(|i| (i.name().0, item(i)))
                                            .collect(),
                                    },
                                    "attr" | "^attr-private" => {
                                        let mask = items
                                            .iter()
                                            .find(|i| i.name().0 == ATTR_TYPE)
                                            .map_or(0, |i| i.value().data());
                                        let symbols = if mask & (1 << 16 | 1 << 17) != 0 {
                                            items
                                                .iter()
                                                .filter(|i| !internal(i.name().0))
                                                .map(|i| (i.name().0, i.value().data()))
                                                .collect()
                                        } else {
                                            Vec::new()
                                        };
                                        Value::Attr { mask, symbols }
                                    }
                                    "array" => Value::Array(items.iter().map(item).collect()),
                                    "plurals" => {
                                        let mut values: [Option<Item>; 6] = Default::default();
                                        for i in &items {
                                            let slot = match i.name().0 {
                                                ATTR_ZERO => 0,
                                                ATTR_ONE => 1,
                                                ATTR_TWO => 2,
                                                ATTR_FEW => 3,
                                                ATTR_MANY => 4,
                                                ATTR_OTHER => 5,
                                                _ => continue,
                                            };
                                            values[slot] = Some(item(i));
                                        }
                                        Value::Plural(values)
                                    }
                                    "id" => Value::Id,
                                    other => panic!("illegal map type {other}"),
                                }
                            }
                            None => {
                                let v = entry.value().unwrap();
                                let is_ref =
                                    matches!(v.data_type, TYPE_REFERENCE | TYPE_DYNAMIC_REFERENCE);
                                if base == "id" && !is_ref {
                                    Value::Id
                                } else {
                                    Value::Item(Item {
                                        data_type: v.data_type,
                                        data: v.data,
                                    })
                                }
                            }
                        };
                        if to_remove.remove(&(name.clone(), id)) {
                            continue;
                        }
                        let slot = model
                            .entries
                            .entry((type_name.clone(), ty.id()))
                            .or_default()
                            .entry((name.clone(), id))
                            .or_default();
                        slot.values.push((config, value));
                        if entry.is_public() {
                            slot.public = true;
                            if let Some(flags) = spec_flags.remove(&id) {
                                slot.staged |= flags & SPEC_STAGED_API != 0;
                            }
                        }
                        table
                            .names
                            .entry(id)
                            .or_insert_with(|| (pkg_name.clone(), type_name.clone(), name.clone()));
                    }
                }
                PackageChunk::Library(lib) => {
                    for (id, name) in lib.entries() {
                        table.included.insert(id as u8, name.to_string());
                    }
                }
                PackageChunk::Overlayable(o) => {
                    for (_, ids) in o.policies() {
                        for id in ids {
                            let (_, ty, name) = table.names.get(&id.0).unwrap().clone();
                            let type_id = (id.0 >> 16) as u8;
                            let slot = model
                                .entries
                                .entry((ty, type_id))
                                .or_default()
                                .entry((name, id.0))
                                .or_default();
                            slot.overlayable = true;
                        }
                    }
                }
                PackageChunk::StagedAlias(a) => {
                    for (staged, finalized) in a.pairs() {
                        let (_, ty, name) = table.names.get(&finalized.0).unwrap().clone();
                        let type_id = (finalized.0 >> 16) as u8;
                        let entries = model.entries.entry((ty, type_id)).or_default();
                        entries
                            .entry((name.clone(), finalized.0))
                            .or_default()
                            .staged_id = Some(staged.0);
                        // `RemoveResource` looks the staged entry up by name in
                        // its own type, whose id may differ.
                        let staged_type = (staged.0 >> 16) as u8;
                        let removed = model
                            .entries
                            .iter_mut()
                            .filter(|((t, i), _)| {
                                *i == staged_type && *t == table.names[&finalized.0].1
                            })
                            .any(|(_, e)| e.remove(&(name.clone(), staged.0)).is_some());
                        if !removed {
                            to_remove.insert((name, staged.0));
                        }
                    }
                }
                _ => {}
            }
        }
        table.packages[index] = model;
    }
    table
}

/// Writes a reference as `PrettyPrintReferenceImpl` does with `package` the
/// package printed.
fn reference(out: &mut String, sigil: char, id: u32, t: &Table<'_>, package: &str) {
    out.push(sigil);
    if id == 0 {
        out.push_str("null");
        return;
    }
    if id & 0x00ff_0000 != 0
        && let Some((pkg, ty, entry)) = t.names.get(&id)
    {
        if pkg != package {
            write!(out, "{pkg}:").unwrap();
        }
        write!(out, "{ty}/{entry}").unwrap();
        return;
    }
    if id & 0x00ff_0000 != 0 {
        write!(out, "0x{id:08x}").unwrap();
    }
}

/// Writes an item as `ParseBinaryResValue` then `PrettyPrint` do, for a
/// resource of type `ty`.
fn item(out: &mut String, i: &Item, ty: &str, t: &Table<'_>, package: &str) {
    match i.data_type {
        TYPE_REFERENCE | TYPE_DYNAMIC_REFERENCE => reference(out, '@', i.data, t, package),
        TYPE_ATTRIBUTE | TYPE_DYNAMIC_ATTRIBUTE => {
            if i.data == 0 {
                out.push_str("@null");
            } else {
                reference(out, '?', i.data, t, package);
            }
        }
        TYPE_STRING => {
            let pool = t.pool.as_ref().unwrap();
            let text = string(pool, i.data);
            let spans: Vec<_> = pool
                .style(i.data)
                .into_iter()
                .flatten()
                .map_while(Result::ok)
                .collect();
            if !spans.is_empty() {
                write!(out, "(styled string) \"{text}\"").unwrap();
                for s in spans {
                    write!(
                        out,
                        " {}:{},{}",
                        string(pool, s.name()),
                        s.first_char(),
                        s.last_char()
                    )
                    .unwrap();
                }
            } else if ty != "string" && text.starts_with("res/") {
                write!(out, "(file) {text}").unwrap();
                if ty != "raw" {
                    if text.ends_with(".xml") {
                        out.push_str(" type=XML");
                    } else if text.ends_with(".png") {
                        out.push_str(" type=PNG");
                    }
                }
            } else {
                write!(out, "\"{text}\"").unwrap();
            }
        }
        _ => write_aapt2(
            out,
            i.data_type,
            i.data,
            &StringPool::empty(),
            StringStyle::Aapt2,
        )
        .unwrap(),
    }
}

/// Writes a key or a symbol: `[package:]entry(id)`, the id alone, or `???`.
fn key(out: &mut String, id: u32, t: &Table<'_>, package: &str) {
    match t.names.get(&id) {
        Some((pkg, _, entry)) => {
            if !pkg.is_empty() && pkg != package {
                write!(out, "{pkg}:").unwrap();
            }
            write!(out, "{entry}(0x{id:08x})").unwrap();
        }
        None => write!(out, "0x{id:08x}").unwrap(),
    }
}

fn mask_string(mask: u32) -> String {
    if mask == 0xffff {
        return "any".into();
    }
    let names = [
        (1, "reference"),
        (2, "string"),
        (4, "integer"),
        (8, "boolean"),
        (16, "color"),
        (32, "float"),
        (64, "dimension"),
        (128, "fraction"),
        (1 << 16, "enum"),
        (1 << 17, "flags"),
    ];
    names
        .iter()
        .filter(|(b, _)| mask & b != 0)
        .map(|(_, n)| *n)
        .collect::<Vec<_>>()
        .join("|")
}

/// `aapt2`'s `text::Printer`: two spaces per level, written before the
/// first text after each newline.
struct Printer {
    out: String,
    level: usize,
    needs_indent: bool,
}

impl Printer {
    fn print(&mut self, s: &str) {
        let mut parts = s.split('\n').peekable();
        while let Some(part) = parts.next() {
            if !part.is_empty() {
                if self.needs_indent {
                    for _ in 0..self.level {
                        self.out.push_str("  ");
                    }
                    self.needs_indent = false;
                }
                self.out.push_str(part);
            }
            if parts.peek().is_some() {
                self.out.push('\n');
                self.needs_indent = true;
            }
        }
    }

    fn println(&mut self, s: &str) {
        self.print(s);
        self.print("\n");
    }
}

/// Prints the table as `aapt2 dump resources` does.
fn dump(t: &Table<'_>) -> String {
    let mut p = Printer {
        out: String::new(),
        level: 0,
        needs_indent: true,
    };
    p.println("Binary APK");
    let mut packages: Vec<&Model> = t.packages.iter().collect();
    packages.sort_by(|a, b| (a.id, &a.name).cmp(&(b.id, &b.name)));
    // `GetPartitionedView`: a type name seen again in a package (with
    // another id) moves to a new view of the package; the n-th repeat goes
    // to the n-th new view, and each new view is inserted right after its
    // package, so the last created is first.
    type TypeView<'m> = (&'m (String, u8), &'m BTreeMap<(String, u32), EntryModel>);
    let mut views: Vec<(&Model, Vec<TypeView<'_>>)> = Vec::new();
    let mut created: Vec<(&Model, Vec<TypeView<'_>>)> = Vec::new();
    for pkg in packages {
        let mut types: Vec<TypeView<'_>> = pkg.entries.iter().collect();
        types.sort_by(|((an, ai), _), ((bn, bi), _)| (ai, an).cmp(&(bi, bn)));
        let start = created.len();
        let mut next: BTreeMap<&str, usize> = BTreeMap::new();
        let mut kept = Vec::new();
        for ty in types {
            let name = ty.0.0.as_str();
            match next.get(name).copied() {
                None => {
                    next.insert(name, start);
                    kept.push(ty);
                }
                Some(index) => {
                    if created.len() == index {
                        created.push((pkg, Vec::new()));
                    }
                    created[index].1.push(ty);
                    created[index]
                        .1
                        .sort_by(|((an, ai), _), ((bn, bi), _)| (ai, an).cmp(&(bi, bn)));
                    next.insert(name, index + 1);
                }
            }
        }
        views.push((pkg, kept));
    }
    for view in created {
        let at = views
            .iter()
            .position(|(m, _)| (m.id, &m.name) == (view.0.id, &view.0.name))
            .unwrap();
        views.insert(at + 1, view);
    }
    for (pkg, types) in views {
        if !t.included.is_empty() {
            p.println(&format!("DynamicRefTable entryCount={}", t.included.len()));
            p.level += 1;
            for (id, name) in &t.included {
                p.println(&format!("0x{id:02x} -> {name}"));
            }
            p.level -= 1;
        }
        p.println(&format!("Package name={} id={:02x}", pkg.name, pkg.id));
        p.level += 1;
        for ((ty, type_id), entries) in types {
            p.println(&format!(
                "type {ty} id={type_id:02x} entryCount={}",
                entries.len()
            ));
            p.level += 1;
            let mut entries: Vec<_> = entries.iter().collect();
            entries.sort_by(|((an, ai), _), ((bn, bi), _)| {
                ((ai & 0xffff), an).cmp(&((bi & 0xffff), bn))
            });
            for ((name, id), e) in entries {
                let mut line = format!("resource 0x{id:08x} {ty}/{name}");
                if e.public {
                    line.push_str(" PUBLIC");
                }
                if e.staged {
                    line.push_str(" STAGED");
                }
                if e.overlayable {
                    line.push_str(" OVERLAYABLE");
                }
                if let Some(s) = e.staged_id {
                    write!(line, " STAGED_ID=0x{s:08x}").unwrap();
                }
                p.println(&line);
                p.level += 1;
                let mut values: Vec<_> = e.values.iter().collect();
                values.sort_by(|a, b| a.0.compare(&b.0));
                for (config, value) in values {
                    p.print(&format!("({config}) "));
                    let mut head = String::new();
                    let mut body: Vec<String> = Vec::new();
                    match value {
                        Value::Item(i) => item(&mut head, i, ty, t, &pkg.name),
                        Value::Id => head.push_str("(id)"),
                        Value::Style { parent, entries } => {
                            write!(head, "(style) size={}", entries.len()).unwrap();
                            if let Some(parent) = parent {
                                head.push_str(" parent=");
                                match t.names.get(parent) {
                                    Some((ppkg, pty, pname)) => {
                                        if ppkg != &pkg.name {
                                            write!(head, "{ppkg}:").unwrap();
                                        }
                                        write!(head, "{pty}/{pname} (0x{parent:08x})").unwrap();
                                    }
                                    None => write!(head, "0x{parent:08x}").unwrap(),
                                }
                            }
                            for (k, v) in entries {
                                let mut line = String::new();
                                key(&mut line, *k, t, &pkg.name);
                                line.push('=');
                                item(&mut line, v, ty, t, &pkg.name);
                                body.push(line + "\n");
                            }
                        }
                        Value::Attr { mask, symbols } => {
                            write!(head, "(attr) type={}", mask_string(*mask)).unwrap();
                            if !symbols.is_empty() {
                                write!(head, " size={}", symbols.len()).unwrap();
                            }
                            for (k, v) in symbols {
                                let mut line = String::new();
                                key(&mut line, *k, t, &pkg.name);
                                writeln!(line, "=0x{v:08x}").unwrap();
                                body.push(line);
                            }
                        }
                        Value::Array(items) => {
                            write!(head, "(array) size={}", items.len()).unwrap();
                            let mut line = String::from("[");
                            for (i, it) in items.iter().enumerate() {
                                if i != 0 && i % 4 == 0 {
                                    line.push('\n');
                                    line.push(' ');
                                }
                                item(&mut line, it, ty, t, &pkg.name);
                                if i != items.len() - 1 {
                                    line.push_str(", ");
                                }
                            }
                            line.push_str("]\n");
                            body.push(line);
                        }
                        Value::Plural(values) => {
                            let names = ["zero", "one", "two", "few", "many", "other"];
                            write!(head, "(plurals) size={}", values.iter().flatten().count())
                                .unwrap();
                            for (n, v) in names.iter().zip(values) {
                                if let Some(v) = v {
                                    let mut line = format!("{n}=");
                                    item(&mut line, v, ty, t, &pkg.name);
                                    body.push(line + "\n");
                                }
                            }
                        }
                    }
                    p.println(&head);
                    p.level += 1;
                    for line in body {
                        p.print(&line);
                    }
                    p.level -= 1;
                }
                p.level -= 1;
            }
            p.level -= 1;
        }
        p.level -= 1;
    }
    p.out
}

fn fixtures() -> Vec<PathBuf> {
    let mut out: Vec<_> = fs::read_dir(samples().join("arsc"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "apk"))
        .collect();
    out.sort();
    out
}

#[test]
fn dump_resources_equals_aapt2() {
    let all = fixtures();
    assert_eq!(all.len(), 4);
    for path in &all {
        let data = table_of(path);
        let table = build(&data);
        let want = fs::read_to_string(format!("{}.resources.txt", path.display())).unwrap();
        let got = dump(&table);
        if got != want {
            for (i, (g, w)) in got.lines().zip(want.lines()).enumerate() {
                assert_eq!(g, w, "{} line {}", path.display(), i + 1);
            }
            assert_eq!(
                got.lines().count(),
                want.lines().count(),
                "{}",
                path.display()
            );
        }
    }
}

#[test]
fn fixtures_load_where_android_loads_them() {
    for path in fixtures() {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let data = table_of(&path);
        let arsc = Arsc::parse(&data, &Limits::NONE).unwrap();
        assert!(arsc.notes().is_empty(), "{name}: {:?}", arsc.notes());
        // 16-bit offsets (aapt2 writes them for a minimum SDK of 34): older
        // releases count them as 32-bit and refuse the table. Sparse types
        // (a minimum SDK of 32) count their pairs, which Android 5 to 7.1
        // compare with the type spec's count and refuse.
        let (faults, first_loaded): (&[TableFault], u32) = match name.as_str() {
            "compact.apk" => (
                &[
                    TableFault::TypeOffsetsOverlapWide,
                    TableFault::TypeOffsetsPastSize,
                ],
                34,
            ),
            "sparse.apk" => (&[TableFault::TypeCountDiffers], 26),
            _ => (&[], 21),
        };
        let found: Vec<_> = arsc.faults().map(|(f, _)| f).collect();
        assert_eq!(found, faults, "{name}");
        for api in [21, 24, 26, 28, 30, 31, 33, 34, 35, 37] {
            let refused = arsc.android_refusal(Platform::api(api)).is_some();
            assert_eq!(refused, api < first_loaded, "{name} on {api}");
        }
    }
}

/// Every archive with a `.resources.txt` listing in the directory named by
/// `APKSCOPE_REAL_ARSC`, against that listing (`aapt2 dump resources`).
/// The framework's own table makes such a directory: `android.jar` of a
/// platform and its dump.
#[test]
#[ignore = "reads APKSCOPE_REAL_ARSC"]
fn real_tables_equal_aapt2() {
    let Ok(dir) = env::var("APKSCOPE_REAL_ARSC") else {
        eprintln!("APKSCOPE_REAL_ARSC is not set");
        return;
    };
    let mut checked = 0;
    for e in fs::read_dir(&dir).unwrap() {
        let path = e.unwrap().path();
        let name = path.to_string_lossy().into_owned();
        let Some(archive) = name.strip_suffix(".resources.txt") else {
            continue;
        };
        let data = table_of(Path::new(archive));
        let want = fs::read_to_string(&path).unwrap();
        let got = dump(&build(&data));
        let mut lines = 0;
        for (i, (g, w)) in got.lines().zip(want.lines()).enumerate() {
            assert_eq!(g, w, "{archive} line {}", i + 1);
            lines += 1;
        }
        assert_eq!(got.lines().count(), want.lines().count(), "{archive}");
        let arsc = Arsc::parse(&data, &Limits::NONE).unwrap();
        println!(
            "{archive}: {lines} lines equal; faults {:?}",
            arsc.faults().collect::<Vec<_>>()
        );
        checked += 1;
    }
    assert!(checked > 0);
}

/// `ManifestExtractor::DefaultConfig`: portrait, mdpi, a very high SDK
/// (`SDK_CUR_DEVELOPMENT`, 10000), 320x480 dp, normal screen size.
fn badging_default() -> Config {
    Config::default()
        .with_orientation(1)
        .with_density(160)
        .with_sdk_version(10000)
        .with_screen_width_dp(320)
        .with_screen_height_dp(480)
        .with_smallest_screen_width_dp(320)
        .with_screen_layout(2)
}

/// `BestConfigValue`: over the values in configuration order, the last
/// that matches and is better than or equal to the best so far.
fn badging_best<'a>(
    arsc: &Arsc<'a>,
    id: ResId,
    request: &Config,
) -> Option<apkscope::arsc::Entry<'a>> {
    let mut values: Vec<_> = arsc.candidates(id).collect();
    values.sort_by(|a, b| a.1.config().config().compare(&b.1.config().config()));
    let mut best: Option<(Config, apkscope::arsc::TypeChunk<'a>)> = None;
    for (_, chunk, _) in values {
        let config = chunk.config().config();
        if !config.matches(request) {
            continue;
        }
        if let Some((b, _)) = &best
            && !config.is_better_than(b, Some(request))
            && config.compare(b) != Ordering::Equal
        {
            continue;
        }
        best = Some((config, chunk));
    }
    best.and_then(|(_, chunk)| chunk.entry(id.entry()))
        .map(|e| e.unwrap())
}

/// Checks every label and icon line of an archive's `aapt2 dump badging`
/// listing (beside it, `.badging.txt`) against aapt2's choice made with the
/// crate's rules, and against the crate's runtime choice; returns how many
/// lines were checked and how many of those the runtime chose differently.
fn check_badging(path: &Path) -> (usize, usize) {
    let name = path.display().to_string();
    let bytes = fs::read(path).unwrap();
    let apk = Apk::parse(&bytes, &Limits::NONE).unwrap();
    let mut scratch = Vec::new();
    let manifest = apk
        .read(&apk.manifest_entry().unwrap(), &mut scratch, &Limits::NONE)
        .unwrap()
        .data
        .to_vec();
    let doc = Axml::parse(&manifest, &Limits::NONE).unwrap();
    let root = doc.root().unwrap().unwrap();
    let app = doc
        .children(&root)
        .map(|c| c.unwrap())
        .find(|e| e.name().unwrap().eq_str("application"))
        .unwrap();
    // A reference to resolve, or the literal text (the same for every
    // configuration).
    let value_of = |attr: u32| {
        app.find(ResId(attr)).map(|a| match a.typed().data_type() {
            TYPE_REFERENCE | TYPE_DYNAMIC_REFERENCE => Ok(ResId(a.typed().data())),
            _ => Err(a.raw_value().map(|s| s.to_string()).unwrap_or_default()),
        })
    };
    let (label, icon) = (value_of(0x0101_0001), value_of(0x0101_0002));
    let data = table_of(path);
    let arsc = Arsc::parse(&data, &Limits::NONE).unwrap();
    let pool = arsc.strings().unwrap();
    let text = |e: apkscope::arsc::Entry<'_>| string(pool, e.value().unwrap().data);
    let listing = fs::read_to_string(format!("{name}.badging.txt")).unwrap();
    let (mut checked, mut runtime_differs) = (0, 0);
    for line in listing.lines() {
        let (request, id, want) = if let Some(rest) = line.strip_prefix("application-label") {
            let Some((tag, value)) = rest.split_once(":'") else {
                continue;
            };
            let tag = tag.strip_prefix('-').unwrap_or("");
            (
                badging_default().with_bcp47_locale(tag),
                label.clone().unwrap(),
                value.trim_end_matches('\''),
            )
        } else if let Some(rest) = line.strip_prefix("application-icon-") {
            let (density, value) = rest.split_once(":'").unwrap();
            (
                badging_default().with_density(density.parse().unwrap()),
                icon.clone().unwrap(),
                value.trim_end_matches('\''),
            )
        } else {
            continue;
        };
        let id = match id {
            Ok(id) => id,
            Err(literal) => {
                assert_eq!(literal, want, "{name}: {line}");
                checked += 1;
                continue;
            }
        };
        // `normalizeForOutput` escapes backslashes, newlines and quotes.
        let got = text(badging_best(&arsc, id, &request).unwrap())
            .replace('\\', "\\\\")
            .replace('\n', "\\n")
            .replace('"', "\\\"");
        assert_eq!(got, want, "{name}: {line}");
        let runtime = arsc.resolve(id, &request).unwrap().unwrap();
        if text(runtime.entry) != text(badging_best(&arsc, id, &request).unwrap()) {
            runtime_differs += 1;
        }
        checked += 1;
    }
    (checked, runtime_differs)
}

#[test]
fn badging_labels_and_icons_resolve_as_aapt2() {
    for path in fixtures() {
        let (checked, differs) = check_badging(&path);
        assert!(checked >= 9, "{}: {checked}", path.display());
        assert_eq!(differs, 0, "{}", path.display());
    }
}

/// The badging listings in the directory named by `APKSCOPE_REAL_ARSC`.
#[test]
#[ignore = "reads APKSCOPE_REAL_ARSC"]
fn real_badging_resolves_as_aapt2() {
    let Ok(dir) = env::var("APKSCOPE_REAL_ARSC") else {
        return;
    };
    for e in fs::read_dir(&dir).unwrap() {
        let path = e.unwrap().path();
        let name = path.to_string_lossy().into_owned();
        if let Some(archive) = name.strip_suffix(".badging.txt") {
            let (checked, differs) = check_badging(Path::new(archive));
            println!(
                "{archive}: {checked} labels and icons as aapt2 chooses them; the runtime order differs on {differs}"
            );
        }
    }
}

/// Returns entry `name` of the ZIP at `path`.
fn zip_entry(path: &Path, name: &str) -> Vec<u8> {
    let bytes = fs::read(path).unwrap();
    let zip = Zip::parse(&bytes, &Limits::NONE).unwrap();
    let entry = zip.by_name(name.as_bytes()).unwrap();
    let mut scratch = Vec::new();
    zip.read(&entry, &mut scratch, &Limits::NONE)
        .unwrap()
        .data
        .to_vec()
}

/// The values of each resource of an `aapt2 dump resources` listing: per
/// resource line, each configuration's value with its continuation lines.
fn values_by_resource(listing: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut resource: Option<String> = None;
    let mut value: Option<String> = None;
    let flush = |out: &mut BTreeMap<String, BTreeSet<String>>,
                 resource: &Option<String>,
                 value: &mut Option<String>| {
        if let (Some(r), Some(v)) = (resource, value.take()) {
            out.entry(r.clone()).or_default().insert(v);
        }
    };
    for line in listing.lines() {
        if let Some(rest) = line.strip_prefix("    resource ") {
            flush(&mut out, &resource, &mut value);
            resource = Some(rest.to_owned());
            out.entry(rest.to_owned()).or_default();
        } else if line.starts_with("        ") {
            if let Some(v) = value.as_mut() {
                v.push('\n');
                v.push_str(line.trim());
            }
        } else if line.starts_with("      ") {
            flush(&mut out, &resource, &mut value);
            value = Some(line.trim().to_owned());
        } else {
            flush(&mut out, &resource, &mut value);
            resource = None;
        }
    }
    flush(&mut out, &resource, &mut value);
    out
}

/// **An App Bundle's table converts as bundletool converts it.** The base
/// module's `resources.pb`, flattened, holds every resource with every
/// value the APK set bundletool built from the bundle holds across its
/// master and configuration splits: names, ids, flags, overlayables,
/// attributes with their symbols, styles with their parents and ordered
/// keys, arrays, plurals, styled and escaped strings, files, and each
/// value's configuration. Bundletool adds one resource, `xml/splits0`, the
/// list of splits the master's manifest names.
#[test]
fn aab_table_flattens_as_bundletool_converts_it() {
    let bundle = samples().join("bundle");
    let pb = zip_entry(&bundle.join("app.aab"), "base/resources.pb");
    let flat = ProtoTable::parse(&pb).flatten(&Limits::NONE).unwrap();
    let ours = values_by_resource(&dump(&build(&flat)));

    let set = fs::read_to_string(bundle.join("app.apks.unzip.txt")).unwrap();
    let splits: Vec<&str> = set
        .lines()
        .filter(|l| l.starts_with("splits/base-") && !l.contains('_'))
        .collect();
    assert_eq!(splits.len(), 14);
    let mut theirs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for split in splits {
        let apk = zip_entry(&bundle.join("app.apks"), split);
        let apk = Apk::parse(&apk, &Limits::NONE).unwrap();
        let entry = apk.resources_entry().unwrap();
        let mut scratch = Vec::new();
        let table = apk
            .read(&entry, &mut scratch, &Limits::NONE)
            .unwrap()
            .data
            .to_vec();
        for (resource, values) in values_by_resource(&dump(&build(&table))) {
            theirs.entry(resource).or_default().extend(values);
        }
    }
    assert!(
        theirs
            .remove("0x7f100001 xml/splits0")
            .is_some_and(|v| v.len() == 1)
    );
    assert_eq!(ours.len(), 51);
    assert_eq!(ours, theirs);

    // The pools hold their strings in bundletool's order: the value pool
    // styles first, then by priority (file paths first), configuration
    // and bytes; the type and key pools in first use order. Bundletool's
    // master holds what its splits do not, and its own `splits0`.
    let master = zip_entry(&bundle.join("app.apks"), "splits/base-master.apk");
    let master = Apk::parse(&master, &Limits::NONE).unwrap();
    let entry = master.resources_entry().unwrap();
    let mut scratch = Vec::new();
    let master = master
        .read(&entry, &mut scratch, &Limits::NONE)
        .unwrap()
        .data
        .to_vec();
    let pools = |data: &[u8]| -> [(Vec<String>, u32); 3] {
        let arsc = Arsc::parse(data, &Limits::NONE).unwrap();
        let all = |pool: &StringPool<'_>| -> (Vec<String>, u32) {
            (
                (0..pool.len()).map(|i| string(pool, i)).collect(),
                (0..pool.len()).filter(|&i| pool.style(i).is_some()).count() as u32,
            )
        };
        let package = arsc.packages().next().unwrap();
        [
            all(arsc.strings().unwrap()),
            all(package.type_strings().unwrap()),
            all(package.key_strings().unwrap()),
        ]
    };
    let ours = pools(&flat);
    let theirs = pools(&master);
    for ((ours, our_styles), (theirs, their_styles)) in ours.iter().zip(&theirs) {
        assert_eq!(our_styles, their_styles);
        let common: Vec<&String> = ours.iter().filter(|s| theirs.contains(s)).collect();
        let their_common: Vec<&String> = theirs.iter().filter(|s| ours.contains(s)).collect();
        assert_eq!(common, their_common);
        let added: Vec<&String> = theirs.iter().filter(|s| !ours.contains(s)).collect();
        assert!(added.iter().all(|s| s.contains("splits0")), "{added:?}");
    }
    assert_eq!(ours[0].0[0], "Some bold and italic text");
    assert!(ours[0].0[1].starts_with("res/"));
}

/// A protobuf varint.
fn pb_varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

/// A varint field.
fn pb_int(field: u32, v: u64) -> Vec<u8> {
    let mut out = pb_varint(u64::from(field) << 3);
    out.extend(pb_varint(v));
    out
}

/// A length-delimited field holding `parts`.
fn pb_msg(field: u32, parts: &[Vec<u8>]) -> Vec<u8> {
    let body = parts.concat();
    let mut out = pb_varint((u64::from(field) << 3) | 2);
    out.extend(pb_varint(body.len() as u64));
    out.extend(body);
    out
}

/// A string field.
fn pb_str(field: u32, s: &str) -> Vec<u8> {
    pb_msg(field, &[s.as_bytes().to_vec()])
}

/// A `ConfigValue` of `locale` and `product` holding `value`.
fn pb_value(locale: &str, product: &str, value: Vec<u8>) -> Vec<u8> {
    pb_msg(
        6,
        &[
            pb_msg(1, &[pb_str(3, locale), pb_str(25, product)]),
            pb_msg(2, &[value]),
        ],
    )
}

/// A `Value` holding a `String` item.
fn pb_string(s: &str) -> Vec<u8> {
    pb_msg(4, &[pb_msg(2, &[pb_str(1, s)])])
}

/// An `Entry` of `id` and `name` with `parts`.
fn pb_entry(id: u64, name: &str, parts: &[Vec<u8>]) -> Vec<u8> {
    let mut all = vec![pb_msg(1, &[pb_int(1, id)]), pb_str(2, name)];
    all.extend_from_slice(parts);
    pb_msg(3, &all)
}

/// A `Type` of `id` and `name` holding `entries`.
fn pb_type(id: u64, name: &str, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut all = vec![pb_msg(1, &[pb_int(1, id)]), pb_str(2, name)];
    all.extend_from_slice(entries);
    pb_msg(3, &all)
}

/// A `ResourceTable` naming shared library `com.lib` at 0x02 and holding
/// package `com.feature` at 0x80 with `types`.
fn pb_table(types: &[Vec<u8>]) -> Vec<u8> {
    let mut package = vec![pb_msg(1, &[pb_int(1, 0x80)]), pb_str(2, "com.feature")];
    package.extend_from_slice(types);
    [
        pb_msg(5, &[pb_msg(1, &[pb_int(1, 2)]), pb_str(2, "com.lib")]),
        pb_msg(2, &package),
    ]
    .concat()
}

/// The table of [`a_converted_table_keeps_aapt2s_model`].
fn model_table() -> Vec<u8> {
    let reference = |id: u64| pb_msg(1, &[pb_int(2, id)]);
    let style_entry = |key: u64, value: u64| {
        pb_msg(
            3,
            &[
                pb_msg(3, &[pb_int(2, key)]),
                pb_msg(4, &[pb_msg(7, &[pb_int(6, value)])]),
            ],
        )
    };
    let plural = |arity: u64, s: &str| {
        pb_msg(
            1,
            &[pb_int(3, arity), pb_msg(4, &[pb_msg(2, &[pb_str(1, s)])])],
        )
    };
    pb_table(&[
        pb_type(
            1,
            "string",
            &[
                pb_entry(
                    0,
                    "dup",
                    &[
                        pb_msg(3, &[pb_int(1, 2)]),
                        pb_value("", "", pb_string("same")),
                        pb_value("fr", "", pb_string("same")),
                        pb_msg(8, &[pb_msg(2, &[pb_string("hidden")])]),
                    ],
                ),
                pb_entry(
                    1,
                    "prod",
                    &[
                        pb_value("", "tablet", pb_string("tablet")),
                        pb_value("", "", pb_string("phone")),
                    ],
                ),
                pb_entry(
                    3,
                    "path",
                    &[pb_value(
                        "",
                        "",
                        pb_msg(4, &[pb_msg(5, &[pb_str(1, "same")])]),
                    )],
                ),
                pb_entry(
                    4,
                    "styled",
                    &[pb_value(
                        "",
                        "",
                        pb_msg(
                            4,
                            &[pb_msg(
                                4,
                                &[
                                    pb_str(1, "bold"),
                                    pb_msg(2, &[pb_str(1, "b"), pb_int(2, 0), pb_int(3, 3)]),
                                ],
                            )],
                        ),
                    )],
                ),
            ],
        ),
        pb_type(
            2,
            "plurals",
            &[pb_entry(
                0,
                "count",
                &[pb_value(
                    "",
                    "",
                    pb_msg(
                        5,
                        &[pb_msg(5, &[plural(1, "a"), plural(1, "b"), plural(5, "c")])],
                    ),
                )],
            )],
        ),
        pb_type(
            3,
            "style",
            &[pb_entry(
                0,
                "s",
                &[pb_value(
                    "",
                    "",
                    [
                        pb_int(3, 1),
                        pb_msg(
                            5,
                            &[pb_msg(
                                2,
                                &[
                                    reference(0x0103_0000),
                                    style_entry(0x8004_0000, 3),
                                    style_entry(0x0001_0001, 2),
                                    style_entry(0x0101_0001, 1),
                                ],
                            )],
                        ),
                    ]
                    .concat(),
                )],
            )],
        ),
        pb_type(
            4,
            "attr",
            &[pb_entry(
                0,
                "a",
                &[pb_value(
                    "",
                    "",
                    pb_msg(5, &[pb_msg(1, &[pb_int(1, 4), pb_int(2, 0), pb_int(3, 9)])]),
                )],
            )],
        ),
        pb_type(5, "styleable", &[pb_entry(0, "S", &[])]),
        pb_type(
            7,
            "id",
            &[pb_entry(
                0,
                "anchor",
                &[
                    pb_msg(7, &[pb_int(2, 0x8007_0005)]),
                    pb_value(
                        "",
                        "",
                        [pb_int(3, 1), pb_msg(4, &[pb_msg(6, &[])])].concat(),
                    ),
                ],
            )],
        ),
    ])
}

/// **A converted table keeps aapt2's model.** The shared libraries are the
/// table's and the package's own mapping of its id. Of two products in one
/// configuration the last is written; a plural form given twice keeps its
/// last item and its first string leaves the pool; a style's keys are
/// ordered with a dynamic id after a framework one; an attribute states its
/// bounds; a styleable type is not written, so the type pool fills its id
/// and the next with `?5` and `?6`; a staged id becomes an alias to the
/// entry. The value pool holds the styled string first, then a file path
/// (high priority) apart from the same text as a string, a string shared by
/// two configurations once, and the string of a value disabled by a
/// feature flag.
#[test]
fn a_converted_table_keeps_aapt2s_model() {
    let pb = model_table();
    let flat = ProtoTable::parse(&pb).flatten(&Limits::NONE).unwrap();
    let expected = [
        "Binary APK",
        "DynamicRefTable entryCount=2",
        "  0x02 -> com.lib",
        "  0x80 -> com.feature",
        "Package name=com.feature id=80",
        "  type string id=01 entryCount=4",
        "    resource 0x80010000 string/dup PUBLIC",
        "      () \"same\"",
        "      (fr) \"same\"",
        "    resource 0x80010001 string/prod",
        "      () \"tablet\"",
        "    resource 0x80010003 string/path",
        "      () \"same\"",
        "    resource 0x80010004 string/styled",
        "      () (styled string) \"bold\" b:0,3",
        "  type plurals id=02 entryCount=1",
        "    resource 0x80020000 plurals/count",
        "      () (plurals) size=2",
        "        one=\"b\"",
        "        other=\"c\"",
        "  type style id=03 entryCount=1",
        "    resource 0x80030000 style/s",
        "      () (style) size=3 parent=0x01030000",
        "        0x01010001=1",
        "        0x00010001=2",
        "        a(0x80040000)=3",
        "  type attr id=04 entryCount=1",
        "    resource 0x80040000 attr/a",
        "      () (attr) type=integer",
        "  type id id=07 entryCount=1",
        "    resource 0x80070000 id/anchor STAGED_ID=0x80070005",
        "      () (id)",
    ];
    assert_eq!(dump(&build(&flat)).lines().collect::<Vec<_>>(), expected);

    let arsc = Arsc::parse(&flat, &Limits::NONE).unwrap();
    let all = |pool: &StringPool<'_>| -> Vec<String> {
        (0..pool.len()).map(|i| string(pool, i)).collect()
    };
    let values = arsc.strings().unwrap();
    assert_eq!(
        all(values),
        [
            "bold", "same", "b", "c", "hidden", "phone", "same", "tablet"
        ]
    );
    assert!(values.style(0).is_some() && values.style(1).is_none());
    let package = arsc.packages().next().unwrap();
    assert_eq!(
        all(package.type_strings().unwrap()),
        ["string", "plurals", "style", "attr", "?5", "?6", "id"]
    );
    assert_eq!(
        all(package.key_strings().unwrap()),
        ["dup", "prod", "path", "styled", "count", "s", "a", "anchor"]
    );
    let kinds: Vec<&str> = package
        .chunks()
        .map(|c| match c {
            PackageChunk::Pool(_) => "pool",
            PackageChunk::TypeSpec(_) => "spec",
            PackageChunk::Type(_) => "type",
            PackageChunk::Library(_) => "library",
            PackageChunk::Overlayable(_) => "overlayable",
            PackageChunk::StagedAlias(_) => "alias",
            _ => "other",
        })
        .collect();
    assert_eq!(
        kinds,
        [
            "pool", "pool", "spec", "type", "type", "spec", "type", "spec", "type", "spec", "type",
            "spec", "type", "library", "alias"
        ]
    );
    let strings = package.type_spec(1).unwrap();
    assert_eq!(
        (0..4)
            .map(|i| strings.flags(i).unwrap())
            .collect::<Vec<_>>(),
        [SPEC_PUBLIC | CONFIG_LOCALE, 0, 0, 0]
    );
    let entry = |type_id: u8, index: u16| {
        package
            .types_of(type_id)
            .next()
            .unwrap()
            .entry(index)
            .unwrap()
            .unwrap()
    };
    assert!(!entry(1, 0).is_weak() && entry(3, 0).is_weak() && entry(7, 0).is_weak());
    assert_eq!(
        package.types_of(7).next().unwrap().header().entry_count(),
        6
    );
    let bounds: Vec<(u32, u32)> = entry(4, 0)
        .map()
        .unwrap()
        .items()
        .map(|item| {
            let item = item.unwrap();
            (item.name().0, item.value().data())
        })
        .collect();
    assert_eq!(bounds, [(ATTR_TYPE, 4), (ATTR_MIN, 0), (ATTR_MAX, 9)]);
}

/// **What aapt2 refuses to convert is refused.** Two values in one
/// configuration and product (two products are two values); an entry
/// without an id; an overlayable without a policy or naming no group; a
/// reference to a macro in a type that is written (a macro type is not);
/// a style parent without an id; a locale aapt2 cannot read. Past
/// `inflate_bytes` the output stops.
#[test]
fn what_aapt2_refuses_is_refused() {
    let flatten = |pb: Vec<u8>, limits: &Limits| ProtoTable::parse(&pb).flatten(limits).map(drop);
    let refused = |pb: Vec<u8>| flatten(pb, &Limits::NONE).unwrap_err();
    let strings =
        |values: &[Vec<u8>]| pb_table(&[pb_type(1, "string", &[pb_entry(0, "x", values)])]);

    assert!(matches!(
        refused(strings(&[
            pb_value("", "", pb_string("a")),
            pb_value("", "", pb_string("b"))
        ])),
        Error::Unsupported {
            what: "duplicate configuration in resource table",
            ..
        }
    ));
    assert!(
        flatten(
            strings(&[
                pb_value("", "", pb_string("a")),
                pb_value("", "p", pb_string("b"))
            ]),
            &Limits::NONE
        )
        .is_ok()
    );

    let anonymous = pb_msg(
        2,
        &[
            pb_str(2, "p"),
            pb_msg(
                3,
                &[
                    pb_str(2, "string"),
                    pb_msg(3, &[pb_str(2, "x"), pb_value("", "", pb_string("a"))]),
                ],
            ),
        ],
    );
    assert!(matches!(
        refused(anonymous),
        Error::NotFound {
            what: "resource table entry id"
        }
    ));

    let overlayable = |item: Vec<u8>| {
        [
            pb_msg(3, &[pb_str(1, "group"), pb_str(3, "actor")]),
            strings(&[pb_value("", "", pb_string("a")), pb_msg(5, &[item])]),
        ]
        .concat()
    };
    assert!(matches!(
        refused(overlayable(pb_int(4, 0))),
        Error::NotFound {
            what: "overlayable policy"
        }
    ));
    assert!(matches!(
        refused(overlayable(pb_int(4, 1))),
        Error::BadIndex {
            what: "overlayable_idx",
            ..
        }
    ));
    assert!(flatten(overlayable(pb_msg(3, &[vec![1, 5]])), &Limits::NONE).is_ok());
    assert!(matches!(
        refused(overlayable(pb_int(3, 10))),
        Error::Unsupported {
            what: "overlayable policy",
            value: 10
        }
    ));

    let to_macro = pb_value("", "", pb_msg(4, &[pb_msg(1, &[pb_str(3, "macro/m")])]));
    assert!(matches!(
        refused(strings(slice::from_ref(&to_macro))),
        Error::Unsupported {
            what: "resource table reference to a macro",
            ..
        }
    ));
    assert!(
        flatten(
            pb_table(&[pb_type(1, "macro", &[pb_entry(0, "x", &[to_macro])])]),
            &Limits::NONE
        )
        .is_ok()
    );

    let orphan = pb_value(
        "",
        "",
        pb_msg(5, &[pb_msg(2, &[pb_msg(1, &[pb_str(3, "style/p")])])]),
    );
    assert!(matches!(
        refused(pb_table(&[pb_type(
            1,
            "style",
            &[pb_entry(0, "s", &[orphan])]
        )])),
        Error::NotFound {
            what: "resource table style parent id"
        }
    ));

    assert!(matches!(
        refused(strings(&[pb_value("en-abcdefghi", "", pb_string("a"))])),
        Error::Malformed {
            what: "configuration locale",
            ..
        }
    ));

    let table = strings(&[pb_value("", "", pb_string("a"))]);
    let size = ProtoTable::parse(&table)
        .flatten(&Limits::NONE)
        .unwrap()
        .len() as u64;
    assert!(flatten(table.clone(), &Limits::NONE.with_inflate_bytes(size)).is_ok());
    assert!(matches!(
        flatten(table, &Limits::NONE.with_inflate_bytes(size / 2)),
        Err(Error::LimitExceeded {
            what: "inflate_bytes",
            ..
        })
    ));
}
