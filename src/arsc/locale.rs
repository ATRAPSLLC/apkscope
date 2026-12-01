//! Locale data as resource matching uses it: the likely script of a
//! language and region, and which of two regions is closer to a request.
//!
//! Locales are packed as `packLocale` packs them: the two packed language
//! bytes in the high half of a `u32`, the two packed region bytes in the
//! low half. Scripts are packed the same way from their four letters.
//!
//! Source: `frameworks/base/libs/androidfw/LocaleData.cpp`
//! (`localeDataComputeScript`, `localeDataCompareRegions`,
//! `localeDataIsCloseToUsEnglish`, `findParent`, `findAncestors`,
//! `findDistance`) and `include/androidfw/LocaleDataLookup.h`
//! (`packLocale`, `dropRegion`, `hasRegion`) at `android17-release`; the
//! tables are in [`locale_data`](super::locale_data).

use crate::arsc::locale_data::{
    LIKELY_SCRIPTS, MAX_PARENT_DEPTH, PARENTS, REPRESENTATIVE, SCRIPT_CODES,
};

/// `es-US`.
const US_SPANISH: u32 = 0x6573_5553;
/// `es-MX`.
const MEXICAN_SPANISH: u32 = 0x6573_4d58;
/// `es-419`.
const LATIN_AMERICAN_SPANISH: u32 = 0x6573_a424;
/// The root locale.
const ROOT: u32 = 0;
/// `en` and `en-001`, where the search for English ancestors stops.
const ENGLISH_STOP_LIST: [u32; 2] = [0x656e_0000, 0x656e_8400];
/// `Latn`.
const LATIN: [u8; 4] = *b"Latn";

/// Packs a language and a region (`packLocale`).
pub fn pack(language: [u8; 2], region: [u8; 2]) -> u32 {
    u32::from_be_bytes([language[0], language[1], region[0], region[1]])
}

/// Packs a script's four letters.
fn pack_script(script: [u8; 4]) -> u32 {
    u32::from_be_bytes(script)
}

/// Returns whether a packed locale has a region (`hasRegion`).
fn has_region(packed: u32) -> bool {
    packed & 0x0000_ffff != 0
}

/// Returns the packed locale without its region (`dropRegion`).
fn drop_region(packed: u32) -> u32 {
    packed & 0xffff_0000
}

/// Returns the likely script of a packed locale (`lookupLikelyScript`).
pub fn likely_script(packed: u32) -> Option<[u8; 4]> {
    let i = LIKELY_SCRIPTS
        .binary_search_by(|&(k, _)| k.cmp(&packed))
        .ok()?;
    let (_, script) = LIKELY_SCRIPTS.get(i)?;
    SCRIPT_CODES.get(usize::from(*script)).copied()
}

/// Returns whether a packed locale with `script` is representative of its
/// language (`isLocaleRepresentative`).
pub fn is_representative(packed: u32, script: [u8; 4]) -> bool {
    let key = (u64::from(packed) << 32) | u64::from(pack_script(script));
    REPRESENTATIVE.binary_search(&key).is_ok()
}

/// Returns the table's parent of a packed locale written in `script`
/// (`findParentLocalePackedKey`).
pub fn parent_key(packed: u32, script: [u8; 4]) -> Option<u32> {
    let key = (pack_script(script), packed);
    let i = PARENTS
        .binary_search_by(|&(s, c, _)| (s, c).cmp(&key))
        .ok()?;
    PARENTS.get(i).map(|&(_, _, p)| p)
}

/// Returns the parent of a packed locale written in `script`
/// (`findParent`): for a locale with a region, the table's parent, else
/// the locale without its region; for one without, the root (the table is
/// not consulted).
pub fn parent(packed: u32, script: [u8; 4]) -> u32 {
    if !has_region(packed) {
        return ROOT;
    }
    parent_key(packed, script).unwrap_or(drop_region(packed))
}

/// Returns the script the platform computes for a language and region
/// (`localeDataComputeScript`): the likely script of the pair, else of the
/// language alone, else none.
pub fn compute_script(language: [u8; 2], region: [u8; 2]) -> [u8; 4] {
    if language[0] == 0 {
        return [0; 4];
    }
    let key = pack(language, region);
    if let Some(script) = likely_script(key) {
        return script;
    }
    if region[0] != 0
        && let Some(script) = likely_script(drop_region(key))
    {
        return script;
    }
    [0; 4]
}

/// Walks the ancestors of `packed` (itself first) until one is in
/// `stop`: returns how many were visited and the index in `stop` reached
/// (`findAncestors`). With `out`, records the ancestors visited.
fn ancestors(
    packed: u32,
    script: [u8; 4],
    stop: &[u32],
    mut out: Option<&mut [u32; MAX_PARENT_DEPTH + 1]>,
) -> (usize, Option<usize>) {
    let mut ancestor = packed;
    let mut count = 0_usize;
    loop {
        if let Some(out) = out.as_deref_mut()
            && let Some(slot) = out.get_mut(count)
        {
            *slot = ancestor;
        }
        count = count.saturating_add(1);
        if let Some(i) = stop.iter().position(|&s| s == ancestor) {
            return (count, Some(i));
        }
        ancestor = parent(ancestor, script);
        if ancestor == ROOT || count > MAX_PARENT_DEPTH {
            return (count, None);
        }
    }
}

/// Returns whether `es-US` or `es-MX`.
fn is_special_spanish(packed: u32) -> bool {
    packed == US_SPANISH || packed == MEXICAN_SPANISH
}

/// Compares two regions for a request: positive when `left` is closer,
/// negative when `right` is, zero when they are equal
/// (`localeDataCompareRegions`).
pub fn compare_regions(
    left: [u8; 2],
    right: [u8; 2],
    language: [u8; 2],
    script: [u8; 4],
    region: [u8; 2],
) -> i64 {
    if left == right {
        return 0;
    }
    let mut l = pack(language, left);
    let mut r = pack(language, right);
    let request = pack(language, region);
    let (l_special, r_special) = (is_special_spanish(l), is_special_spanish(r));
    if l_special && !r_special && r != LATIN_AMERICAN_SPANISH {
        l = LATIN_AMERICAN_SPANISH;
    } else if r_special && !l_special && l != LATIN_AMERICAN_SPANISH {
        r = LATIN_AMERICAN_SPANISH;
    }
    let mut chain = [0_u32; MAX_PARENT_DEPTH + 1];
    let (count, reached) = ancestors(request, script, &[l, r], Some(&mut chain));
    match reached {
        Some(0) => return 1,
        Some(1) => return -1,
        _ => {}
    }
    let request_chain = chain.get(..count).unwrap_or(&chain);
    let distance = |supported: u32| -> i64 {
        let (n, index) = ancestors(supported, script, request_chain, None);
        // `supported_ancestor_count + request_ancestors_index - 1`, the
        // index -1 when the chain never meets the request's.
        let index = index.map_or(-1, |i| i as i64);
        (n as i64).saturating_add(index).saturating_sub(1)
    };
    let (ld, rd) = (distance(l), distance(r));
    if ld != rd {
        return rd.saturating_sub(ld);
    }
    let (lrep, rrep) = (is_representative(l, script), is_representative(r, script));
    if lrep != rrep {
        return i64::from(lrep).saturating_sub(i64::from(rrep));
    }
    i64::from(r).saturating_sub(i64::from(l))
}

/// Returns whether English in `region` is closer to US English than to
/// international English (`localeDataIsCloseToUsEnglish`).
pub fn is_close_to_us_english(region: [u8; 2]) -> bool {
    let packed = pack(*b"en", region);
    matches!(
        ancestors(packed, LATIN, &ENGLISH_STOP_LIST, None),
        (_, Some(0))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn likely_scripts() {
        assert_eq!(compute_script(*b"en", *b"US"), *b"Latn");
        assert_eq!(compute_script(*b"sr", *b"RS"), *b"Cyrl");
        assert_eq!(compute_script(*b"zh", *b"TW"), *b"Hant");
        assert_eq!(compute_script(*b"zh", *b"CN"), *b"Hans");
        assert_eq!(compute_script(*b"ar", [0, 0]), *b"Arab");
        assert_eq!(compute_script([0, 0], *b"US"), [0; 4]);
    }

    #[test]
    fn parents_and_regions() {
        // en-AU's parent is en-001; en-US has none but en.
        assert_eq!(parent(pack(*b"en", *b"AU"), LATIN), 0x656e_8400);
        assert_eq!(parent(pack(*b"en", *b"US"), LATIN), pack(*b"en", [0, 0]));
        assert_eq!(parent(pack(*b"en", [0, 0]), LATIN), ROOT);
        assert!(is_close_to_us_english(*b"US"));
        assert!(is_close_to_us_english([0, 0]));
        assert!(!is_close_to_us_english(*b"GB"));
        // For a request of en-AU, en-GB (under en-001) is closer than en-US.
        assert!(compare_regions(*b"GB", *b"US", *b"en", LATIN, *b"AU") > 0);
        assert!(compare_regions(*b"US", *b"GB", *b"en", LATIN, *b"AU") < 0);
        assert_eq!(compare_regions(*b"GB", *b"GB", *b"en", LATIN, *b"AU"), 0);
        // es-US and es-MX count as es-419: for a US Spanish request, Mexican
        // Spanish beats Spanish without a region.
        assert!(compare_regions(*b"MX", [0, 0], *b"es", LATIN, *b"US") > 0);
        assert!(compare_regions([0, 0], *b"MX", *b"es", LATIN, *b"US") < 0);
    }
}
