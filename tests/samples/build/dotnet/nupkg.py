"""Rewrites a package `dotnet pack` made so that a rebuild gives the same bytes.

    python3 -I nupkg.py <packed.nupkg> <out.nupkg>

NuGet names the package's core-properties part and the relationships in
_rels/.rels at random, and stamps every entry with the time of the pack. The
part is renamed after the digest of its content, each relationship's id is
derived from its target, and every entry takes one fixed time. The entries
keep their order, content and compression.
"""

import hashlib
import re
import sys
import zipfile

FIXED = (2020, 1, 2, 3, 4, 6)
PART = re.compile(r"^package/services/metadata/core-properties/[0-9a-f]{32}\.psmdcp$")


def main(source, target):
    with zipfile.ZipFile(source) as packed:
        entries = [(info, packed.read(info)) for info in packed.infolist()]
    renamed = {}
    for info, data in entries:
        if PART.match(info.filename):
            name = "package/services/metadata/core-properties/%s.psmdcp" % hashlib.md5(data).hexdigest()
            renamed["/" + info.filename] = "/" + name
    with zipfile.ZipFile(target, "w") as out:
        for info, data in entries:
            name = info.filename
            if "/" + name in renamed:
                name = renamed["/" + name][1:]
            if name == "_rels/.rels":
                text = data.decode("utf-8")
                for old, new in renamed.items():
                    text = text.replace(old, new)
                text = re.sub(
                    r'Target="([^"]*)" Id="R[0-9A-F]+"',
                    lambda m: 'Target="%s" Id="R%s"'
                    % (m.group(1), hashlib.sha256(m.group(1).encode()).hexdigest()[:16].upper()),
                    text,
                )
                data = text.encode("utf-8")
            fixed = zipfile.ZipInfo(name, FIXED)
            fixed.compress_type = info.compress_type
            fixed.external_attr = info.external_attr
            out.writestr(fixed, data)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
