"""Writes src/manifest/attrs.rs from the framework's attrs_manifest.xml and
public-final.xml.

    python3 -I tests/data/gen_manifest_attrs.py tests/data src/manifest/attrs.rs

Every public attribute (public-final.xml, type attr) with its id, and for
every manifest styleable (attrs_manifest.xml, declare-styleable
AndroidManifest*) its members that have a public id, sorted by id: the
order in which the platform requests them (R.styleable arrays are sorted).
tests/manifest_attrs.rs reads the same files and checks every row.
"""

import re
import subprocess
import sys

src = sys.argv[1]
public = re.findall(r'<public type="attr" name="([^"]+)" id="(0x[0-9a-f]+)"',
                    open(f"{src}/public-final.xml").read())
ids = {name: int(i, 16) for name, i in public}
manifest = open(f"{src}/attrs_manifest.xml").read()
styleables = []
# A styleable is either self-closing (no members) or closed by its tag.
for name, closing, body in re.findall(
        r'<declare-styleable name="(AndroidManifest[A-Za-z]*)"[^>]*?(/>|>(.*?)</declare-styleable>)',
        manifest, re.S):
    members = []
    for a in re.findall(r'<attr name="([^"]+)"', body):
        a = a.removeprefix("android:")
        if a in ids and ids[a] not in members:
            members.append(ids[a])
    styleables.append((name, sorted(members)))


def const(name):
    return re.sub(r'(?<=[a-z0-9])(?=[A-Z])', '_', name).upper()


used = sorted({i for _, m in styleables for i in m})
by_id = {v: k for k, v in ids.items()}
lines = [
    "//! The framework's public attributes and the manifest styleables.",
    "//!",
    "//! Transcribed by `tests/data/gen_manifest_attrs.py` from",
    "//! `frameworks/base/core/res/res/values/public-final.xml` and",
    "//! `attrs_manifest.xml` at `android17-release`, and checked row by row",
    "//! against committed copies by `tests/manifest_attrs.rs`.",
    "",
    "/// The attributes of the manifest styleables, by name.",
    "pub mod attr {",
]
for i in used:
    lines.append(f"    /// `android:{by_id[i]}`.")
    lines.append(f"    pub const {const(by_id[i])}: u32 = 0x{i:08x};")
lines.append("}")
lines.append("")
lines.append("/// Every public framework attribute: id and name, sorted by id.")
lines.append(f"pub static PUBLIC: [(u32, &str); {len(ids)}] = [")
for i in sorted(ids.values()):
    lines.append(f"    (0x{i:08x}, \"{by_id[i]}\"),")
lines.append("];")
lines.append("")
lines.append("/// The manifest styleables: name and the ids of their public members,")
lines.append("/// sorted, as the platform requests them.")
lines.append(f"pub static STYLEABLES: [(&str, &[u32]); {len(styleables)}] = [")
for name, members in styleables:
    body = ", ".join(f"0x{m:08x}" for m in members)
    lines.append(f"    (\"{name}\", &[{body}]),")
lines.append("];")
open(sys.argv[2], "w").write("\n".join(lines) + "\n")
# The repository's formatting (its rustfmt.toml, found from the output's
# directory), so the generated file passes `cargo +nightly fmt --check`.
subprocess.run(["rustfmt", "+nightly", "--edition", "2024", sys.argv[2]], check=True)
print(f"{len(ids)} public attributes, {len(used)} in manifest styleables, {len(styleables)} styleables")
