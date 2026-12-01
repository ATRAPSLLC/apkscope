"""Writes the ZIP fixtures with Python's zipfile (an independent writer).

    python3 -I zips.py OUTDIR

plain.zip      stored and deflated entries, a directory, a UTF-8 name
comment.zip    an archive comment
stream.zip     written to an unseekable stream: data descriptors (bit 3)
zip64local.zip ZIP64 extra fields in the local headers (force_zip64)

Every entry has a fixed time, so a rebuild gives the same bytes.
"""

import io
import sys
import zipfile

out = sys.argv[1]
payload = bytes(range(256)) * 64
text = ("text line with é\n" * 500).encode()
WHEN = (2020, 1, 2, 3, 4, 6)


def put(z, name, data, method):
    """Writes one entry with the fixed time."""
    info = zipfile.ZipInfo(name, date_time=WHEN)
    info.compress_type = method
    z.writestr(info, data)


def entries(z):
    """Writes the common entries."""
    put(z, "dir/", b"", zipfile.ZIP_STORED)
    put(z, "stored.bin", payload, zipfile.ZIP_STORED)
    put(z, "deflated.txt", text, zipfile.ZIP_DEFLATED)
    put(z, "café/ümläut.txt", b"utf-8 name", zipfile.ZIP_DEFLATED)
    put(z, "empty", b"", zipfile.ZIP_STORED)


with zipfile.ZipFile(f"{out}/plain.zip", "w") as z:
    entries(z)

with zipfile.ZipFile(f"{out}/comment.zip", "w") as z:
    entries(z)
    z.comment = b"an archive comment"


class Unseekable(io.RawIOBase):
    """A write-only stream that cannot seek, so zipfile writes descriptors."""

    def __init__(self, f):
        self.f = f

    def writable(self):
        return True

    def write(self, b):
        return self.f.write(b)


with open(f"{out}/stream.zip", "wb") as f:
    with zipfile.ZipFile(Unseekable(f), "w") as z:
        entries(z)

with zipfile.ZipFile(f"{out}/zip64local.zip", "w", allowZip64=True) as z:
    for name, data, method in [
        ("stored.bin", payload, zipfile.ZIP_STORED),
        ("deflated.txt", text, zipfile.ZIP_DEFLATED),
    ]:
        info = zipfile.ZipInfo(name, date_time=WHEN)
        info.compress_type = method
        with z.open(info, "w", force_zip64=True) as w:
            w.write(data)
