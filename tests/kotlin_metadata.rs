//! Kotlin metadata against kotlin-metadata-jvm (`tests/samples/kotlin/`):
//! every class's kind, name, functions and properties, read from the D8 and
//! R8 builds, equal the listing kotlin-metadata-jvm printed from the
//! compiler's class files.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items
)]

use std::path::{Path, PathBuf};

use apkscope::{
    Dex, Limits,
    dex::annotation::AnnotationSet,
    kotlin::{KotlinMetadata, MetadataKind},
};

fn render(dex: &Dex<'_>) -> Vec<String> {
    let limits = Limits::NONE.with_metadata_bytes(1 << 20);
    let mut out = Vec::new();
    let mut scratch = Vec::new();
    let mut classes: Vec<(String, Vec<String>)> = Vec::new();
    for class in dex.classes() {
        let Some(dir) = class.annotations().unwrap() else {
            continue;
        };
        if dir.class_annotations_off() == 0 {
            continue;
        }
        let set = AnnotationSet::parse(
            dex.data(),
            dir.class_annotations_off() as usize,
            &Limits::NONE,
        )
        .unwrap();
        for item in set.iter() {
            let Some(meta) =
                KotlinMetadata::from_annotation(dex, item.unwrap().annotation()).unwrap()
            else {
                continue;
            };
            let descriptor = class.descriptor().unwrap().to_str().unwrap().to_string();
            let jvm = descriptor[1..descriptor.len() - 1].to_owned();
            let mut lines = vec![format!("class {jvm} kind={}", meta.kind_value().unwrap())];
            for part in meta.facade_parts().unwrap() {
                lines.push(format!("  part {}", part.unwrap().to_str().unwrap()));
            }
            let Some(decoded) = meta.decode(&mut scratch, &limits).unwrap() else {
                classes.push((jvm, lines));
                continue;
            };
            let name = |i: u32| {
                let mut s = String::new();
                decoded.write_name(i, &mut s).unwrap();
                s
            };
            if meta.kind().unwrap() == Some(MetadataKind::Class) {
                lines.push(format!(
                    "  name {}",
                    name(decoded.class_name().unwrap().unwrap())
                ));
            }
            for f in decoded.functions().unwrap() {
                lines.push(format!("  fun {}", name(f.unwrap())));
            }
            for p in decoded.properties().unwrap() {
                lines.push(format!("  val {}", name(p.unwrap())));
            }
            classes.push((jvm, lines));
        }
    }
    classes.sort();
    for (_, lines) in classes {
        out.extend(lines);
    }
    out
}

#[test]
fn metadata_equals_kotlin_metadata_jvm() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/samples/kotlin");
    for name in ["d8.dex", "r8.dex"] {
        let data = std::fs::read(dir.join(name)).unwrap();
        let dex = Dex::parse(&data).unwrap();
        let want: Vec<String> = std::fs::read_to_string(dir.join(format!("{name}.metadata.txt")))
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(render(&dex), want, "{name}");
    }
}

#[test]
fn absent_elements_read_as_their_defaults() {
    // The `$WhenMappings` class (kind 3, no payload) with its `k` element
    // renamed to a string that names no element: Kotlin reads kind 1, the
    // annotation's default, and so does the crate.
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/samples/kotlin/d8.dex");
    let mut d = std::fs::read(&path).unwrap();
    let dex = Dex::parse(&d).unwrap();
    let mut patch = None;
    for class in dex.classes() {
        if !class
            .descriptor()
            .unwrap()
            .to_str()
            .unwrap()
            .ends_with("$WhenMappings;")
        {
            continue;
        }
        let dir = class.annotations().unwrap().unwrap();
        let set = AnnotationSet::parse(
            dex.data(),
            dir.class_annotations_off() as usize,
            &Limits::NONE,
        )
        .unwrap();
        for item in set.iter() {
            let a = item.unwrap().annotation();
            let Some(meta) = KotlinMetadata::from_annotation(&dex, a).unwrap() else {
                continue;
            };
            assert_eq!(meta.kind_value().unwrap(), 3);
            assert!(
                meta.decode(&mut Vec::new(), &Limits::NONE)
                    .unwrap()
                    .is_none()
            );
            let k = a
                .elements()
                .map(Result::unwrap)
                .find(|e| dex.string(e.name).unwrap().raw() == b"k")
                .unwrap();
            // Another string whose index encodes in as many bytes.
            let other = (0..dex.strings().len() as u32)
                .map(apkscope::dex::ids::StringIdx)
                .find(|&i| {
                    i != k.name
                        && (i.0 < 128) == (k.name.0 < 128)
                        && dex.string(i).unwrap().raw() == b"d2"
                })
                .unwrap();
            patch = Some((k.offset, other.0));
        }
    }
    // The element name is a ULEB128 of one or two bytes here.
    let (at, idx) = patch.unwrap();
    if idx < 128 {
        d[at] = idx as u8;
    } else {
        assert!(idx < 1 << 14);
        d[at] = (idx & 0x7f) as u8 | 0x80;
        d[at + 1] = (idx >> 7) as u8;
    }
    let dex = Dex::parse(&d).unwrap();
    let mut seen = false;
    for class in dex.classes() {
        if !class
            .descriptor()
            .unwrap()
            .to_str()
            .unwrap()
            .ends_with("$WhenMappings;")
        {
            continue;
        }
        let dir = class.annotations().unwrap().unwrap();
        let set = AnnotationSet::parse(
            dex.data(),
            dir.class_annotations_off() as usize,
            &Limits::NONE,
        )
        .unwrap();
        for item in set.iter() {
            if let Some(meta) =
                KotlinMetadata::from_annotation(&dex, item.unwrap().annotation()).unwrap()
            {
                assert_eq!(meta.kind_value().unwrap(), 1);
                assert_eq!(meta.kind().unwrap(), Some(MetadataKind::Class));
                seen = true;
            }
        }
    }
    assert!(seen);
}
