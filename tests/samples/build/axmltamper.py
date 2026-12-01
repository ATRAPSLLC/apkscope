"""Writes tampered copies of binary XML documents built by aapt2.

    python3 -I axmltamper.py <manifest.xml> <layout.xml> <out dir>

<manifest.xml> is a binary manifest with a UTF-16 string pool and
<layout.xml> a binary layout with a UTF-8 pool, both as aapt2 link writes
them. Each case changes one thing and is written to <out dir>/<case>.xml.
The layout is chunk type 0x0003, header 8: string pool, resource map, then
nodes (ResourceTypes.h, ResXMLTree_header, ResXMLTree_node,
ResXMLTree_attrExt, ResXMLTree_attribute).
"""

import struct
import sys


def chunks(b, start, end):
    """Returns (offset, type, header size, size) of the chunks in b[start:end]."""
    out = []
    at = start
    while at + 8 <= end:
        t, h, s = struct.unpack_from("<HHI", b, at)
        out.append((at, t, h, s))
        at += s
    return out


class Doc:
    """A document split into its outer header, prelude chunks and nodes."""

    def __init__(self, b):
        t, h, s = struct.unpack_from("<HHI", b, 0)
        assert t == 3 and h == 8 and s == len(b)
        self.parts = [bytes(b[o:o + sz]) for (o, _, _, sz) in chunks(b, 8, s)]

    def types(self):
        return [struct.unpack_from("<H", p, 0)[0] for p in self.parts]

    def bytes(self, outer_type=3):
        body = b"".join(self.parts)
        return struct.pack("<HHI", outer_type, 8, 8 + len(body)) + body

    def index(self, chunk_type, n=0):
        """Returns the index of the n-th part of chunk_type."""
        found = [i for i, t in enumerate(self.types()) if t == chunk_type]
        return found[n]


def element(part):
    """Returns (header size, attrExt fields) of a start element node."""
    h = struct.unpack_from("<H", part, 2)[0]
    return h, list(struct.unpack_from("<IIHHHHHH", part, h))


def with_attributes(part, start, size, attrs):
    """Rebuilds a start element with attributes `attrs` (20-byte records)
    placed `start` bytes from the extension and `size` bytes apart."""
    h, ext = element(part)
    ext[2], ext[3], ext[4] = start, size, len(attrs)
    body = bytearray(struct.pack("<IIHHHHHH", *ext))
    body += b"\0" * (start - 20 + size * len(attrs) + max(0, 20 - size))
    # Records closer than 20 bytes overlap; each is written whole in order.
    for k, a in enumerate(attrs):
        at = start + size * k
        body[at:at + 20] = a
    node = bytearray(part[:h]) + body
    struct.pack_into("<I", node, 4, len(node))
    return bytes(node)


def attributes(part):
    h, ext = element(part)
    start, size, count = ext[2], ext[3], ext[4]
    return [part[h + start + size * i: h + start + size * i + 20] for i in range(count)]


def main():
    manifest = Doc(open(sys.argv[1], "rb").read())
    layout = Doc(open(sys.argv[2], "rb").read())
    out = sys.argv[3]
    cases = {}

    # The outer chunk type is not RES_XML_TYPE: Android 15 and later refuse.
    cases["outer-type"] = manifest.bytes(outer_type=0)

    # Bytes after the document: its declared size is used.
    cases["trailing"] = manifest.bytes() + b"\0" * 16

    # A declared size beyond the data: every release refuses.
    b = bytearray(manifest.bytes())
    struct.pack_into("<I", b, 4, len(b) + 4)
    cases["oversize"] = bytes(b)

    # An unknown chunk between the string pool and the resource map: skipped.
    d = Doc(manifest.bytes())
    d.parts.insert(1, struct.pack("<HHI", 0x0042, 8, 16) + b"\x5a" * 8)
    cases["unknown-prelude"] = d.bytes()

    # An unknown node type between two nodes: skipped.
    d = Doc(manifest.bytes())
    at = d.index(0x0102, 1)
    d.parts.insert(at, struct.pack("<HHIII", 0x0150, 16, 24, 7, 0xFFFFFFFF) + b"\xa5" * 8)
    cases["unknown-node"] = d.bytes()

    # A second string pool before the real one: the last is used.
    d = Doc(manifest.bytes())
    empty_pool = struct.pack("<HHIIIIII", 1, 28, 28, 0, 0, 0, 0, 0)
    d.parts.insert(0, empty_pool)
    cases["repeated-pool"] = d.bytes()

    # No string pool at all: every release refuses.
    d = Doc(manifest.bytes())
    del d.parts[d.index(0x0001)]
    cases["no-pool"] = d.bytes()

    # Attributes four bytes after the standard start, and 24 bytes apart.
    d = Doc(manifest.bytes())
    i = d.index(0x0102, 0)
    d.parts[i] = with_attributes(d.parts[i], 24, 20, attributes(d.parts[i]))
    cases["attr-start-24"] = d.bytes()
    d = Doc(manifest.bytes())
    i = d.index(0x0102, 0)
    d.parts[i] = with_attributes(d.parts[i], 20, 24, attributes(d.parts[i]))
    cases["attr-size-24"] = d.bytes()

    # One attribute at a 16-byte stride: Android 17 refuses, earlier releases
    # read 20 bytes from the stride.
    d = Doc(manifest.bytes())
    i = d.index(0x0102, 1)
    d.parts[i] = with_attributes(d.parts[i], 20, 16, attributes(d.parts[i])[:1])
    cases["attr-size-16"] = d.bytes()

    # An attribute name index past the pool.
    d = Doc(manifest.bytes())
    i = d.index(0x0102, 2)
    p = bytearray(d.parts[i])
    h, ext = element(p)
    struct.pack_into("<I", p, h + ext[2] + 4, 0x7FFF0000)
    d.parts[i] = bytes(p)
    cases["name-past-pool"] = d.bytes()

    # The string "name" blanked in the UTF-16 pool: the resource map still
    # gives the attribute's id.
    d = Doc(manifest.bytes())
    pool = bytearray(d.parts[d.index(0x0001)])
    count, _, flags, strings_start = struct.unpack_from("<IIII", pool, 8)
    assert flags & 0x100 == 0
    for k in range(count):
        off = struct.unpack_from("<I", pool, 28 + 4 * k)[0]
        n = struct.unpack_from("<H", pool, strings_start + off)[0]
        text = pool[strings_start + off + 2: strings_start + off + 2 + 2 * n].decode("utf-16-le")
        if text == "name":
            struct.pack_into("<HH", pool, strings_start + off, 0, 0)
            break
    else:
        raise SystemExit("no string 'name'")
    d.parts[d.index(0x0001)] = bytes(pool)
    cases["blank-name"] = d.bytes()

    # The last unit of the UTF-16 string data is not NUL: Android 7 and later
    # refuse.
    d = Doc(manifest.bytes())
    i = d.index(0x0001)
    pool = bytearray(d.parts[i])
    _, _, _, strings_start, styles_start = struct.unpack_from("<IIIII", pool, 8)
    assert styles_start == 0
    struct.pack_into("<H", pool, len(pool) - 2, 0x41)
    d.parts[i] = bytes(pool)
    cases["pool-unterminated"] = d.bytes()

    # A node in the middle with a header size below 16: the walk ends there.
    d = Doc(manifest.bytes())
    i = d.index(0x0102, 3)
    p = bytearray(d.parts[i])
    struct.pack_into("<H", p, 2, 8)
    d.parts[i] = bytes(p)
    cases["bad-node"] = d.bytes()

    # A UTF-8 string whose UTF-16 length is off by one: Android reads it as
    # absent.
    d = Doc(layout.bytes())
    i = d.index(0x0001)
    pool = bytearray(d.parts[i])
    count, _, flags, strings_start = struct.unpack_from("<IIII", pool, 8)
    assert flags & 0x100
    off = struct.unpack_from("<I", pool, 28 + 4 * (count - 1))[0]
    pool[strings_start + off] += 1
    d.parts[i] = bytes(pool)
    cases["utf8-length"] = d.bytes()

    # Every value type aapt2 prints, in the layout's attributes, raw values
    # removed.
    values = [
        (0x00, 0), (0x00, 1), (0x01, 0), (0x01, 0x01000005), (0x02, 0x7F010000),
        (0x07, 0x02010001), (0x08, 0x02010002), (0x04, 0x7FC00000), (0x04, 0xFF800000),
        (0x04, 0x5F000000), (0x04, 0xDF000000), (0x04, 0x00000001), (0x04, 0x3DCCCCCD),
        (0x04, 0x4B800000), (0x05, 0xFFFFFF01), (0x06, 0x00000197), (0x99, 5),
        (0x10, 0x80000000), (0x11, 0xDEADBEEF), (0x12, 2), (0x1E, 0x00000FFF),
        (0x05, (1 << 8) | (1 << 4) | 9),
    ]
    d = Doc(layout.bytes())
    for n in range(3):
        i = d.index(0x0102, n)
        attrs = []
        for a in attributes(d.parts[i]):
            if not values:
                attrs.append(a)
                continue
            t, v = values.pop(0)
            ns, name, _ = struct.unpack_from("<III", a, 0)
            attrs.append(struct.pack("<IIIHBBI", ns, name, 0xFFFFFFFF, 8, 0, t, v))
        d.parts[i] = with_attributes(d.parts[i], 20, 20, attrs)
    assert not values, len(values)
    cases["values"] = d.bytes()

    for name, data in cases.items():
        open(f"{out}/{name}.xml", "wb").write(data)


main()
