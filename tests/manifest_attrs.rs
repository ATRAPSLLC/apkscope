//! The generated attribute table against its sources: every public
//! attribute of `public-final.xml` and every manifest styleable of
//! `attrs_manifest.xml` (copies committed under `tests/data/`), read here
//! with their own parser.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items
)]

use std::collections::BTreeMap;

use apkscope::{
    manifest::{attribute_name, styleable},
    res::ResId,
};

/// The value of `key="..."` in `tag`.
fn value<'s>(tag: &'s str, key: &str) -> Option<&'s str> {
    let at = tag.find(&format!(" {key}=\""))? + key.len() + 3;
    let rest = &tag[at..];
    Some(&rest[..rest.find('"')?])
}

fn public() -> BTreeMap<String, u32> {
    let src = include_str!("data/public-final.xml");
    let mut out = BTreeMap::new();
    for tag in src.split('<').filter(|t| t.starts_with("public ")) {
        if value(tag, "type") == Some("attr") {
            let id = u32::from_str_radix(value(tag, "id").unwrap().trim_start_matches("0x"), 16)
                .unwrap();
            out.insert(value(tag, "name").unwrap().to_owned(), id);
        }
    }
    out
}

#[test]
fn every_public_attribute_is_named() {
    let all = public();
    assert!(all.len() > 1500, "{}", all.len());
    for (name, id) in &all {
        assert_eq!(attribute_name(ResId(*id)), Some(name.as_str()), "{name}");
    }
}

#[test]
fn every_manifest_styleable_lists_its_public_members_sorted() {
    let ids = public();
    let src = include_str!("data/attrs_manifest.xml");
    let mut count = 0;
    for block in src.split("<declare-styleable ").skip(1) {
        let name = value(&format!(" {block}"), "name").unwrap().to_owned();
        if !name.starts_with("AndroidManifest") {
            continue;
        }
        // A self-closing styleable has no members.
        let head_end = block.find('>').unwrap();
        let body = if block[..head_end].ends_with('/') {
            ""
        } else {
            &block[..block.find("</declare-styleable>").unwrap()]
        };
        let mut want: Vec<u32> = body
            .split("<attr ")
            .skip(1)
            .filter_map(|a| value(&format!(" {a}"), "name").map(str::to_owned))
            .filter_map(|n| ids.get(n.trim_start_matches("android:")).copied())
            .collect();
        want.sort_unstable();
        want.dedup();
        assert_eq!(styleable(&name), Some(&want[..]), "{name}");
        count += 1;
    }
    assert_eq!(count, 71);
}
