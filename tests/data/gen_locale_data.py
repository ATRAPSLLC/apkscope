"""Writes src/arsc/locale_data.rs from libandroidfw's LocaleDataLookup.cpp.

    python3 -I tests/data/gen_locale_data.py tests/data/LocaleDataLookup.cpp src/arsc/locale_data.rs

The source is a set of switch statements: lookupLikelyScript (packed
language and region to an index into SCRIPT_CODES), isLocaleRepresentative
(packed locale and script to true), the find<Script>Parent functions (packed
locale to its parent) dispatched by findParentLocalePackedKey, and
getMaxAncestorTreeDepth. Each becomes a sorted table searched by binary
search. tests/locale_data.rs reads the same source and checks every case.
"""

import re
import sys

src = open(sys.argv[1]).read()


def function(name):
    i = src.index(name)
    j = src.index("{", i)
    depth = 0
    for k in range(j, len(src)):
        if src[k] == "{":
            depth += 1
        elif src[k] == "}":
            depth -= 1
            if depth == 0:
                return src[i:k + 1]
    raise SystemExit(f"no end of {name}")


codes = re.findall(r"\{'(.)', '(.)', '(.)', '(.)'\}", function("SCRIPT_CODES"))

likely = []
body = function("const char* lookupLikelyScript(")
pending = []
for line in body.splitlines():
    m = re.match(r"\s*case 0x([0-9A-F]+)u:", line)
    if m:
        pending.append(int(m.group(1), 16))
        continue
    m = re.match(r"\s*return SCRIPT_CODES\[\s*(\d+)u\];", line)
    if m:
        likely += [(k, int(m.group(1))) for k in pending]
        pending = []
assert not pending
likely.sort()

body = function("bool isLocaleRepresentative(")
representative = sorted(int(k, 16) for k in re.findall(r"case 0x([0-9A-F]+)LLU:", body))

dispatch = function("uint32_t findParentLocalePackedKey(")
parents = []
for script, fn in re.findall(r"case 0x([0-9A-F]+)u: // \S+\s*return (\w+)\(", dispatch):
    body = function(f"static uint32_t {fn}(")
    pending = []
    for line in body.splitlines():
        m = re.match(r"\s*case 0x([0-9A-F]+)u:", line)
        if m:
            pending.append(int(m.group(1), 16))
            continue
        m = re.match(r"\s*return 0x([0-9A-F]+)u;", line)
        if m:
            parents += [(int(script, 16), k, int(m.group(1), 16)) for k in pending]
            pending = []
parents.sort()

depth = int(re.search(r"getMaxAncestorTreeDepth\(\) \{\s*return (\d+);", src).group(1))


def rows(items, per_line, fmt):
    out = []
    for i in range(0, len(items), per_line):
        out.append("    " + " ".join(fmt(x) for x in items[i:i + per_line]))
    return "\n".join(out)


out = f"""//! Locale data of the platform's resource matching, as tables.
//!
//! Transcribed by `tests/data/gen_locale_data.py` from
//! `frameworks/base/libs/androidfw/LocaleDataLookup.cpp` at
//! `android17-release` (CLDR data), and checked case by case against a
//! committed copy of that file by `tests/locale_data.rs`. Keys are packed as
//! `packLocale` packs them: language in the high 16 bits, region in the low.

/// The scripts likely scripts name, by index (`SCRIPT_CODES`).
pub static SCRIPT_CODES: [[u8; 4]; {len(codes)}] = [
{rows(codes, 6, lambda c: "*b" + repr("".join(c)).replace("'", '"') + ",")}
];

/// Likely script of a packed language and region, as an index into
/// [`SCRIPT_CODES`], sorted by key (`lookupLikelyScript`).
pub static LIKELY_SCRIPTS: [(u32, u8); {len(likely)}] = [
{rows(likely, 6, lambda p: f"(0x{p[0]:08x}, {p[1]}),")}
];

/// Representative locales: packed language and region in the high 32 bits,
/// packed script in the low 32, sorted (`isLocaleRepresentative`).
pub static REPRESENTATIVE: [u64; {len(representative)}] = [
{rows(representative, 4, lambda k: f"0x{k:016x},")}
];

/// Parent locales: packed script, packed child, packed parent, sorted
/// (`findParentLocalePackedKey` and the `find*Parent` functions).
pub static PARENTS: [(u32, u32, u32); {len(parents)}] = [
{rows(parents, 3, lambda p: f"(0x{p[0]:08x}, 0x{p[1]:08x}, 0x{p[2]:08x}),")}
];

/// The deepest ancestor chain (`getMaxAncestorTreeDepth`).
pub const MAX_PARENT_DEPTH: usize = {depth};
"""
open(sys.argv[2], "w").write(out)
print(f"{len(codes)} scripts, {len(likely)} likely, {len(representative)} representative, "
      f"{len(parents)} parents, depth {depth}")
