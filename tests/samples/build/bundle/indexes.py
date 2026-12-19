"""Writes an XAPK and an APKM holding the APKs bundletool extracted for one
device, with the index each publisher's format carries, and lists the
fields written beside each (<archive>.fields.txt), for the tests to compare.
A v4 signature (<apk>.idsig) found beside an APK is packed beside it.

    python3 -I indexes.py <dir of APKs> <out dir>
"""
import json, os, sys, zipfile

src, out = sys.argv[1], sys.argv[2]
apks = sorted(f for f in os.listdir(src) if f.endswith(".apk"))
# A v4 signature beside an APK is packed beside it.
idsigs = sorted(f for f in os.listdir(src) if f.endswith(".apk.idsig"))
fields = {"package_name": "org.dexscope.bundle", "version_code": "7", "version_name": "1.7"}

def write(path, index_name, index, extra):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(zipfile.ZipInfo(index_name, (2020, 1, 2, 3, 4, 6)), json.dumps(index, indent=1))
        for a in apks + idsigs:
            info = zipfile.ZipInfo(a, (2020, 1, 2, 3, 4, 6))
            z.writestr(info, open(os.path.join(src, a), "rb").read(), zipfile.ZIP_STORED)
        for name, data in extra:
            z.writestr(zipfile.ZipInfo(name, (2020, 1, 2, 3, 4, 6)), data)
    with open(path + ".fields.txt", "w") as f:
        for k, v in fields.items():
            f.write(f"{k}={v}\n")
        for a in apks:
            f.write(f"member={a}\n")
        for a in idsigs:
            f.write(f"signature={a}\n")
        for name, _ in extra:
            f.write(f"expansion={name}\n")

def split_id(a):
    # base-xxhdpi_3.apk: the module, the split's configuration, and the
    # number bundletool's extraction gives its variant.
    config = a[:-4].split("-", 1)[1].rsplit("_", 1)[0]
    return "base" if config == "master" else "config." + config

write(os.path.join(out, "app.xapk"), "manifest.json", {
    "xapk_version": 2,
    "package_name": fields["package_name"],
    "name": "dexscope bundle",
    "version_code": fields["version_code"],
    "version_name": fields["version_name"],
    "min_sdk_version": "21",
    "target_sdk_version": "36",
    "split_apks": [{"file": a, "id": split_id(a)} for a in apks],
    "expansions": [{"file": "Android/obb/org.dexscope.bundle/main.7.org.dexscope.bundle.obb",
                    "install_location": "EXTERNAL_STORAGE",
                    "install_path": "Android/obb/org.dexscope.bundle/main.7.org.dexscope.bundle.obb"}],
}, [("Android/obb/org.dexscope.bundle/main.7.org.dexscope.bundle.obb", b"obb data")])
write(os.path.join(out, "app.apkm"), "info.json", {
    "apkm_version": 5,
    "app_name": "dexscope bundle",
    "pname": fields["package_name"],
    "versioncode": int(fields["version_code"]),
    "release_version": fields["version_name"],
    "min_api": "21",
}, [])
