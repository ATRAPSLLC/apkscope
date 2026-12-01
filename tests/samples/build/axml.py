"""Writes the fixture's AndroidManifest.xml as Android binary XML (AXML).

The manifest names only framework attributes, by their public resource ids
(`android.R.attr`, stable across releases), so no platform `android.jar` is
needed to compile it. Usage: python3 axml.py <out-file>.
"""

import struct
import sys

ANDROID = "http://schemas.android.com/apk/res/android"

# Public framework attribute ids (android.R.attr).
ATTR_IDS = {
    "label": 0x01010001,
    "name": 0x01010003,
    "hasCode": 0x0101000C,
    "minSdkVersion": 0x0101020C,
    "versionCode": 0x0101021B,
    "versionName": 0x0101021C,
    "targetSdkVersion": 0x01010270,
}

TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_BOOLEAN = 0x12

# (tag, [(attr, kind, value)], children); android-namespace attributes only,
# except the manifest's `package`.
MANIFEST = (
    "manifest",
    [
        ("versionCode", TYPE_INT_DEC, 1),
        ("versionName", TYPE_STRING, "1.0"),
        ("package", TYPE_STRING, "org.dexscope.hello"),
    ],
    [
        ("uses-sdk", [("minSdkVersion", TYPE_INT_DEC, 21), ("targetSdkVersion", TYPE_INT_DEC, 23)], []),
        ("uses-permission", [("name", TYPE_STRING, "android.permission.INTERNET")], []),
        (
            "application",
            [("label", TYPE_STRING, "dexscope hello"), ("hasCode", TYPE_BOOLEAN, True)],
            [
                (
                    "activity",
                    [("name", TYPE_STRING, "org.dexscope.hello.Main")],
                    [
                        (
                            "intent-filter",
                            [],
                            [
                                ("action", [("name", TYPE_STRING, "android.intent.action.MAIN")], []),
                                ("category", [("name", TYPE_STRING, "android.intent.category.LAUNCHER")], []),
                            ],
                        )
                    ],
                )
            ],
        ),
    ],
)


def collect(node, attrs, others):
    """Gathers every attribute name and every other string of the tree."""
    tag, attributes, children = node
    others.append(tag)
    for name, kind, value in attributes:
        (attrs if name in ATTR_IDS else others).append(name)
        if kind == TYPE_STRING:
            others.append(value)
    for child in children:
        collect(child, attrs, others)


def unique(items):
    """Returns the items in first-seen order, each once."""
    seen = []
    for item in items:
        if item not in seen:
            seen.append(item)
    return seen


def string_pool(strings):
    """Encodes a UTF-8 string pool chunk."""
    offsets, data = [], b""
    for s in strings:
        offsets.append(len(data))
        raw = s.encode("utf-8")
        assert len(s) < 0x80 and len(raw) < 0x80
        data += bytes([len(s), len(raw)]) + raw + b"\x00"
    data += b"\x00" * (-len(data) % 4)
    header = 28
    strings_start = header + 4 * len(strings)
    size = strings_start + len(data)
    return (
        struct.pack("<HHIIIIII", 0x0001, header, size, len(strings), 0, 0x100, strings_start, 0)
        + b"".join(struct.pack("<I", o) for o in offsets)
        + data
    )


def main(out):
    attrs, others = [], []
    collect(MANIFEST, attrs, others)
    attrs = sorted(unique(attrs), key=lambda name: ATTR_IDS[name])
    strings = attrs + [s for s in unique(["android", ANDROID] + others) if s not in attrs]
    index = {s: i for i, s in enumerate(strings)}
    body = string_pool(strings)
    body += struct.pack("<HHI", 0x0180, 8, 8 + 4 * len(attrs)) + b"".join(
        struct.pack("<I", ATTR_IDS[a]) for a in attrs
    )
    line = [1]

    def node_bytes(node):
        tag, attributes, children = node
        # Framework attributes sort by resource id; `package` (no id) first.
        ordered = sorted(attributes, key=lambda a: ATTR_IDS.get(a[0], -1))
        encoded = b""
        for name, kind, value in ordered:
            ns = index[ANDROID] if name in ATTR_IDS else 0xFFFFFFFF
            if kind == TYPE_STRING:
                raw, data = index[value], index[value]
            elif kind == TYPE_BOOLEAN:
                raw, data = 0xFFFFFFFF, 0xFFFFFFFF if value else 0
            else:
                raw, data = 0xFFFFFFFF, value
            encoded += struct.pack("<IIIHBBI", ns, index[name], raw, 8, 0, kind, data)
        start = struct.pack(
            "<HHIIIIIHHHHHH",
            0x0102, 16, 36 + len(encoded), line[0], 0xFFFFFFFF,
            0xFFFFFFFF, index[tag], 20, 20, len(ordered), 0, 0, 0,
        ) + encoded
        line[0] += 1
        inner = b"".join(node_bytes(child) for child in children)
        end = struct.pack("<HHIIIII", 0x0103, 16, 24, line[0], 0xFFFFFFFF, 0xFFFFFFFF, index[tag])
        line[0] += 1
        return start + inner + end

    namespace = (index["android"], index[ANDROID])
    body += struct.pack("<HHIIIII", 0x0100, 16, 24, 1, 0xFFFFFFFF, *namespace)
    body += node_bytes(MANIFEST)
    body += struct.pack("<HHIIIII", 0x0101, 16, 24, line[0], 0xFFFFFFFF, *namespace)
    with open(out, "wb") as f:
        f.write(struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body)


if __name__ == "__main__":
    main(sys.argv[1])
