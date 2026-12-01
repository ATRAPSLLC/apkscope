# Lists the assemblies a .NET for Android build packed into its assembly
# store: the files of obj/Release/<tfm>/<rid>/linked/shrunk (the trimmed
# assemblies the store generator reads; linked/ when a build has no shrunk
# step), one line each: the name and the file's sha256.
#
#   python3 inputs.py <project dir> <rid>
import hashlib
import pathlib
import sys

project, rid = pathlib.Path(sys.argv[1]), sys.argv[2]
dirs = sorted(project.glob(f"obj/Release/*/{rid}/linked"))
if len(dirs) != 1:
    sys.exit(f"inputs.py: expected one linked directory, found {dirs}")
linked = dirs[0]
source = linked / "shrunk" if (linked / "shrunk").is_dir() else linked
for f in sorted(source.glob("*.dll")):
    print(f.name, hashlib.sha256(f.read_bytes()).hexdigest())
