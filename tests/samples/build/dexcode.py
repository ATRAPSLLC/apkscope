"""Filters a `dexdump -d` listing down to the methods that have code.

Reads the listing on standard input and writes, for each container entry and
each class, the lines naming them, and every method block that has a code
item, with its disassembly. A native or abstract method's block, whose code
is listed as `(none)`, is left out, so a listing of thousands of native
methods keeps only the code it holds.
"""

import re
import sys

METHOD = re.compile(r"^    #\d+\s+: \(in ")
# Lines that end a method block and are kept as they are.
KEPT = re.compile(r"^(Opened |Class #|  Class descriptor|  (Direct|Virtual) methods)")
# Lines that end a method block and are dropped.
ENDS = re.compile(r"^(  \S|Processing |\s*$)")


def main() -> None:
    block: list[str] = []

    def flush() -> None:
        if block and not any("code          : (none)" in line for line in block):
            sys.stdout.writelines(block)
        block.clear()

    in_code = False
    for line in sys.stdin:
        if METHOD.match(line):
            flush()
            block.append(line)
            in_code = True
        elif KEPT.match(line):
            flush()
            in_code = False
            sys.stdout.write(line)
        elif in_code and ENDS.match(line) and not line.startswith("      "):
            flush()
            in_code = False
        elif in_code:
            block.append(line)
    flush()


if __name__ == "__main__":
    main()
