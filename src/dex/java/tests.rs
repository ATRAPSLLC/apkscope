#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests"
)]

use std::{fs, path::Path};

use super::*;
use crate::descriptor::TypeDescriptor;

/// The bytes and the `dexdump` listing of the fixture `name`.
fn fixture(name: &str) -> (Vec<u8>, String) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/samples/dex");
    let dex = fs::read(root.join(name)).unwrap();
    // The listing quotes strings byte for byte, not all of them UTF-8.
    let dump =
        String::from_utf8_lossy(&fs::read(root.join(format!("{name}.dexdump.txt"))).unwrap())
            .into_owned();
    (dex, dump)
}

/// The Java name of a descriptor as `dexdump` prints it (`Lorg/a/B;`).
fn java_of(descriptor: &str) -> String {
    TypeDescriptor::parse(descriptor.as_bytes())
        .unwrap()
        .java()
        .to_string()
}

/// **Every method handle reaches the member `dexdump` lists for it**, its
/// class and name as Java names them, a field handle as a field.
#[test]
fn every_method_handle_reaches_its_listed_member() {
    let (data, dump) = fixture("d8-nodesugar-api26.dex");
    let dex = Dex::parse(&data).unwrap();
    let names = JavaNames::new(&dex, &Limits::NONE);
    let mut lines = dump.lines();
    let mut checked = 0;
    while let Some(line) = lines.next() {
        let Some(index) = line
            .strip_prefix("Method handle #")
            .and_then(|rest| rest.strip_suffix(':'))
        else {
            continue;
        };
        let index: u32 = index.parse().unwrap();
        let kind = lines.next().unwrap().split(": ").nth(1).unwrap().to_owned();
        let target = lines.next().unwrap().split(": ").nth(1).unwrap().to_owned();
        let (class, name) = target.split_once(' ').unwrap();
        let handle = names.handle(MethodHandleIdx(index)).unwrap();
        let want = Member {
            class: java_of(class),
            name: name.to_owned(),
        };
        assert_eq!(handle.member(), &want, "handle {index}");
        let field = kind.contains("put") || kind.contains("get");
        assert_eq!(
            matches!(handle, HandleName::Field(_)),
            field,
            "handle {index}"
        );
        checked += 1;
    }
    assert!(checked >= 7, "the fixture's handles: {checked}");
}

/// **Every call site is its bootstrap method and the name it binds**, as
/// `dexdump` lists its first two link arguments: the handle and the name.
#[test]
fn every_call_site_names_its_bootstrap_and_binding() {
    let (data, dump) = fixture("d8-nodesugar-api26.dex");
    let dex = Dex::parse(&data).unwrap();
    let names = JavaNames::new(&dex, &Limits::NONE);
    let mut lines = dump.lines();
    let mut checked = 0;
    while let Some(line) = lines.next() {
        let Some(index) = line
            .strip_prefix("Call site #")
            .and_then(|rest| rest.split(':').next())
        else {
            continue;
        };
        let index: u32 = index.parse().unwrap();
        let handle: u32 = lines
            .next()
            .unwrap()
            .split(": ")
            .nth(1)
            .unwrap()
            .split(' ')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let binding = lines
            .next()
            .unwrap()
            .split(": ")
            .nth(1)
            .unwrap()
            .trim_end_matches(" (String)")
            .to_owned();
        let site = names.call_site(index).unwrap();
        assert_eq!(
            site.bootstrap,
            names
                .handle(MethodHandleIdx(handle))
                .unwrap()
                .member()
                .clone(),
            "call site {index}"
        );
        assert_eq!(site.name, binding, "call site {index}");
        assert_eq!(
            site.to_string(),
            format!("{}::{binding}", site.bootstrap.qualified()),
        );
        checked += 1;
    }
    assert!(checked >= 3, "the fixture's call sites: {checked}");
}

/// **Types, members and prototypes spell as Java source does.**
#[test]
fn types_members_and_prototypes_spell_as_java() {
    let (data, _) = fixture("d8-nodesugar-api26.dex");
    let dex = Dex::parse(&data).unwrap();
    let names = JavaNames::new(&dex, &Limits::NONE);
    let mut spelled = Vec::new();
    for index in 0..u32::try_from(dex.types().len()).unwrap() {
        spelled.push(names.type_name(TypeIdx(index)).unwrap());
    }
    for name in ["java.lang.String", "int[]", "org.dexscope.corpus.Shapes"] {
        assert!(spelled.iter().any(|s| s == name), "{name} in {spelled:?}");
    }
    assert!(
        spelled
            .iter()
            .all(|s| !s.contains('/') && !s.ends_with(';'))
    );
    let string_value_of = Member {
        class: "java.lang.String".to_owned(),
        name: "valueOf".to_owned(),
    };
    assert_eq!(string_value_of.qualified(), "java.lang.String.valueOf");
    assert_eq!(string_value_of.reference(), "java.lang.String::valueOf");
    let mut signatures = Vec::new();
    for index in 0..u32::try_from(dex.protos().len()).unwrap() {
        signatures.push(names.signature(ProtoIdx(index)).unwrap());
    }
    assert!(
        signatures
            .iter()
            .any(|s| s == "int(int, int, int, int, int, int)"),
        "{signatures:?}"
    );
}

/// **An index past the file's handles or call sites is refused.**
#[test]
fn indices_past_the_tables_are_refused() {
    let (data, _) = fixture("d8-nodesugar-api26.dex");
    let dex = Dex::parse(&data).unwrap();
    let names = JavaNames::new(&dex, &Limits::NONE);
    assert!(matches!(
        names.handle(MethodHandleIdx(u32::MAX)),
        Err(Error::BadIndex { .. })
    ));
    assert!(matches!(
        names.call_site(u32::MAX),
        Err(Error::BadIndex { .. })
    ));
}

/// **An entity is named by the section it indexes**: a type, a method and a
/// call site of the fixture by their sections' codes, and a string, which is
/// its text, as none.
#[test]
fn entities_are_named_by_their_section() {
    let (data, _) = fixture("d8-nodesugar-api26.dex");
    let dex = Dex::parse(&data).unwrap();
    let names = JavaNames::new(&dex, &Limits::NONE);
    assert_eq!(
        names.entity(ItemType::from_code(0x0002), 0).unwrap(),
        Some(Entity::Type(names.type_name(TypeIdx(0)).unwrap()))
    );
    assert_eq!(
        names.entity(ItemType::MethodId, 0).unwrap(),
        Some(Entity::Method(names.method(MethodIdx(0)).unwrap()))
    );
    assert_eq!(
        names.entity(ItemType::CallSiteId, 0).unwrap(),
        Some(Entity::CallSite(names.call_site(0).unwrap()))
    );
    assert_eq!(names.entity(ItemType::StringId, 0).unwrap(), None);
}
