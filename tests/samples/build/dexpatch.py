"""Derives DEX fixtures the compilers do not emit, from D8 output.

    python3 -I dexpatch.py version IN OUT 040
        Rewrites the version in the magic. 040 has the layout of 039.
    python3 -I dexpatch.py hiddenapi IN OUT
        Appends a hiddenapi_class_data_item (map type 0xf000) with one flag
        value per field and method of every class with class data, cycling
        through the lists sdk .. max-target-s and the two domain bits, as the
        platform's `hiddenapi` tool would write it.

Both recompute the Adler-32 checksum and the SHA-1 signature. The layouts
are written from the DEX format (header at 0x00..0x70, map_list, class_data
ULEB128 counts); the result is checked by dexdump, which runs ART's verifier
on the file, so a wrong layout fails the fixture build.
"""

import hashlib
import struct
import sys
import zlib


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def uleb(b, o):
    value, shift = 0, 0
    while True:
        byte = b[o]
        o += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            return value, o


def enc_uleb(v):
    out = bytearray()
    while True:
        byte = v & 0x7F
        v >>= 7
        if v:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def seal(b):
    struct.pack_into("<I", b, 0x20, len(b))
    b[12:32] = hashlib.sha1(bytes(b[32:])).digest()
    struct.pack_into("<I", b, 8, zlib.adler32(bytes(b[12:])) & 0xFFFFFFFF)
    return b


def version(b, v):
    b[4:7] = v.encode()
    return seal(b)


def members(b, class_data_off):
    """Returns the number of fields and methods of a class_data_item."""
    o = class_data_off
    counts = []
    for _ in range(4):
        n, o = uleb(b, o)
        counts.append(n)
    return sum(counts)


def hiddenapi(b):
    map_off = u32(b, 0x34)
    map_size = u32(b, map_off)
    map_end = map_off + 4 + 12 * map_size
    if map_end != len(b):
        raise SystemExit("map_list is not the last item; not supported")
    class_defs_size = u32(b, 0x60)
    class_defs_off = u32(b, 0x64)
    # The item: size, one offset per class, then the flags.
    header = 4 + 4 * class_defs_size
    offsets, flags = [], bytearray()
    values = [0, 1, 2, 3, 4, 5, 6, 7, 0x10 | 1, 0x20 | 0, 0x30 | 2]
    k = 0
    for i in range(class_defs_size):
        class_data_off = u32(b, class_defs_off + 32 * i + 24)
        if class_data_off == 0:
            offsets.append(0)
            continue
        offsets.append(header + len(flags))
        for _ in range(members(b, class_data_off)):
            flags += enc_uleb(values[k % len(values)])
            k += 1
    size = header + len(flags)
    item = struct.pack("<I", size) + b"".join(struct.pack("<I", x) for x in offsets) + bytes(flags)
    # Grow the map by one entry; the item follows it, four-byte aligned.
    struct.pack_into("<I", b, map_off, map_size + 1)
    entry_at = len(b)
    b += b"\0" * 12
    item_off = (len(b) + 3) & ~3
    b += b"\0" * (item_off - len(b))
    struct.pack_into("<HHII", b, entry_at, 0xF000, 0, 1, item_off)
    b += item
    # The data section runs to the end of the file.
    data_off = u32(b, 0x6C)
    struct.pack_into("<I", b, 0x68, len(b) - data_off)
    return seal(b)


def main():
    cmd, src, dst = sys.argv[1:4]
    b = bytearray(open(src, "rb").read())
    if cmd == "version":
        b = version(b, sys.argv[4])
    elif cmd == "hiddenapi":
        b = hiddenapi(b)
    else:
        raise SystemExit("unknown command " + cmd)
    open(dst, "wb").write(bytes(b))


main()
