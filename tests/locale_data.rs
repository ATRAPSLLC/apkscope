//! The locale tables against their source: every case of
//! `LocaleDataLookup.cpp` (a copy committed under `tests/data/`), read here
//! with its own parser, equals what the crate's lookups return.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items
)]

use apkscope::arsc::locale::{is_representative, likely_script, parent, parent_key};

/// The `case` labels and `return` lines of one function, grouped: every
/// label before a `return` maps to it.
fn cases(source: &str, signature: &str) -> Vec<(u64, String)> {
    let start = source.find(signature).unwrap();
    let body = &source[start..];
    let end = body.find("\n}\n").unwrap();
    let mut out = Vec::new();
    let mut pending = Vec::new();
    for line in body[..end].lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("case 0x") {
            let hex: String = rest.chars().take_while(char::is_ascii_hexdigit).collect();
            pending.push(u64::from_str_radix(&hex, 16).unwrap());
        } else if let Some(rest) = line.strip_prefix("return ") {
            for key in pending.drain(..) {
                out.push((key, rest.trim_end_matches(';').to_owned()));
            }
        }
    }
    out
}

fn source() -> &'static str {
    include_str!("data/LocaleDataLookup.cpp")
}

/// The script codes, in order.
fn script_codes() -> Vec<[u8; 4]> {
    let s = source();
    let start = s.find("SCRIPT_CODES[][4] = {").unwrap();
    let body = &s[start..s[start..].find("};").unwrap() + start];
    body.lines()
        .filter_map(|l| {
            let open = l.find('{')?;
            let chars: Vec<u8> = l[open..]
                .split('\'')
                .enumerate()
                .filter(|(i, _)| i % 2 == 1)
                .map(|(_, c)| c.as_bytes()[0])
                .collect();
            (chars.len() == 4).then(|| [chars[0], chars[1], chars[2], chars[3]])
        })
        .collect()
}

#[test]
fn likely_scripts_equal_the_source() {
    let codes = script_codes();
    assert_eq!(codes.len(), 121);
    let all = cases(source(), "const char* lookupLikelyScript(");
    assert!(all.len() > 7000, "{}", all.len());
    for (key, ret) in &all {
        let index: usize = ret
            .trim_start_matches("SCRIPT_CODES[")
            .trim_end_matches("]")
            .trim()
            .trim_end_matches('u')
            .parse()
            .unwrap();
        assert_eq!(likely_script(*key as u32), Some(codes[index]), "{key:08x}");
    }
    // A key not in the table.
    assert_eq!(likely_script(0x7a7a_7a7a), None);
}

#[test]
fn representative_locales_equal_the_source() {
    let s = source();
    let start = s.find("bool isLocaleRepresentative(").unwrap();
    let body = &s[start..start + s[start..].find("\n}\n").unwrap()];
    let keys: Vec<u64> = body
        .lines()
        .filter_map(|l| l.trim().strip_prefix("case 0x"))
        .map(|r| u64::from_str_radix(&r[..16], 16).unwrap())
        .collect();
    assert!(keys.len() > 7000, "{}", keys.len());
    for key in &keys {
        let script = (*key as u32).to_be_bytes();
        assert!(is_representative((key >> 32) as u32, script), "{key:016x}");
    }
    assert!(!is_representative(0x656e_4742, *b"Cyrl"));
}

#[test]
fn parents_equal_the_source() {
    let s = source();
    let dispatch = cases(s, "uint32_t findParentLocalePackedKey(");
    assert_eq!(dispatch.len(), 5);
    let mut count = 0;
    for (script, function) in dispatch {
        let name = function.split('(').next().unwrap();
        let script = (script as u32).to_be_bytes();
        for (child, ret) in cases(s, &format!("static uint32_t {name}(")) {
            let want = u32::from_str_radix(ret.trim_start_matches("0x").trim_end_matches('u'), 16)
                .unwrap();
            if want == 0 {
                continue;
            }
            assert_eq!(parent_key(child as u32, script), Some(want), "{child:08x}");
            // `findParent` consults the table only for a locale with a region.
            let expected = if child & 0xffff != 0 { want } else { 0 };
            assert_eq!(parent(child as u32, script), expected, "{child:08x}");
            count += 1;
        }
    }
    assert!(count > 100, "{count}");
    assert_eq!(parent_key(0x656e_5553, *b"Latn"), None);
    // Without a table parent, the region is dropped.
    assert_eq!(parent(0x656e_5553, *b"Latn"), 0x656e_0000);
}
