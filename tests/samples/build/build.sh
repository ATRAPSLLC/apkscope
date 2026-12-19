#!/bin/sh
# Builds the fixtures under tests/samples/ and records the tool listings the
# tests compare against. Runs inside the image of the Dockerfile beside this
# script, started by run.sh: /w is this directory (read-only), /samples is
# tests/samples/.
#
#   sh /w/build.sh [stage...]
#
# Each stage writes one directory under /samples. Listings are taken with the
# working directory set to the fixture's directory and relative file names, so
# they hold no path of the build machine.
set -eu

# Prints the scratch directory of a stage, created empty.
scratch() {
    d="/tmp/build/$1"
    rm -rf "$d"
    mkdir -p "$d"
    echo "$d"
}

# Records every listing the tools give for an APK, beside it.
list_apk() {
    (
        cd "$(dirname "$1")"
        f=$(basename "$1")
        unzip -Zv "$f" >"$f.unzip.txt"
        aapt2 dump badging "$f" >"$f.badging.txt" 2>&1 || true
        aapt2 dump xmltree --file AndroidManifest.xml "$f" >"$f.xmltree.txt" 2>&1 || true
        apksigner verify --verbose --print-certs "$f" >"$f.apksigner.txt" 2>&1 || true
    )
}

# Records the dexdump listing of a DEX file, beside it, annotations included,
# as stage_dex lists its files.
list_dex() {
    (
        cd "$(dirname "$1")"
        f=$(basename "$1")
        dexdump -a -d -f -h "$f" >"$f.dexdump.txt" 2>&1
    )
}

# The hello fixture: one class (src/org/dexscope/hello/Main.java) dexed by
# D8, a manifest written as binary XML by axml.py, aligned and signed with
# JAR signing and APK signature schemes v2 and v3 (apksigner's defaults for
# a minimum SDK of 21). The signing key is generated once into keys/ and
# kept, and the archive's entry times are fixed, so a rebuild gives the same
# bytes.
stage_hello() {
    t=$(scratch hello)
    out=/samples/hello
    keys=/samples/build/keys
    mkdir -p "$out" "$keys" "$t/classes" "$t/dex" "$t/bin"
    if [ ! -f "$keys/hello.jks" ]; then
        keytool -genkeypair -keystore "$keys/hello.jks" -storepass fixture -keypass fixture \
            -alias fixture -keyalg RSA -keysize 2048 -validity 36500 \
            -dname "CN=dexscope hello" >/dev/null 2>&1
    fi
    javac --release 8 -nowarn -d "$t/classes" src/org/dexscope/hello/Main.java 2>/dev/null
    java -cp /opt/sdk/build-tools/37.0/lib/d8.jar com.android.tools.r8.D8 --release --min-api 21 \
        --output "$t/dex" "$t/classes/org/dexscope/hello/Main.class"
    python3 -I axml.py "$t/bin/AndroidManifest.xml"
    jar -c -M --date=2020-01-02T03:04:06Z -f "$t/unsigned.apk" \
        -C "$t/bin" AndroidManifest.xml -C "$t/dex" classes.dex
    zipalign -f 4 "$t/unsigned.apk" "$t/aligned.apk"
    apksigner sign --ks "$keys/hello.jks" --ks-pass pass:fixture --min-sdk-version 21 \
        --out "$out/hello.apk" "$t/aligned.apk"
    rm -f "$out/hello.apk.idsig"
    cp "$t/dex/classes.dex" "$out/classes.dex"
    list_apk "$out/hello.apk"
    list_dex "$out/classes.dex"
    echo "hello: built"
}

# The DEX corpus: the Java sources under corpus/ compiled once, then dexed by
# D8 and R8 of build-tools 37 at several minimum API levels (the DEX version
# follows the level), debug and release. Each file gets a dexdump listing with
# the file header, class details, annotations and disassembly.
stage_dex() {
    t=$(scratch dex)
    out=/samples/dex
    mkdir -p "$out" "$t/classes"
    lib=/opt/sdk/platforms/android-36/android.jar
    javac --release 11 -g -parameters -nowarn -d "$t/classes" corpus/org/dexscope/corpus/*.java
    classes=$(find "$t/classes" -name '*.class' | sort)
    d8() { # name min-api mode
        rm -rf "$t/$1" && mkdir -p "$t/$1"
        java -cp /opt/sdk/build-tools/37.0/lib/d8.jar com.android.tools.r8.D8 \
            --"$3" --min-api "$2" --lib "$lib" --output "$t/$1" $classes
        cp "$t/$1/classes.dex" "$out/$1.dex"
    }
    r8() { # name min-api
        rm -rf "$t/$1" && mkdir -p "$t/$1"
        java -cp /opt/sdk/build-tools/37.0/lib/d8.jar com.android.tools.r8.R8 \
            --release --min-api "$2" --lib "$lib" --pg-conf corpus/r8-rules.pro \
            --output "$t/$1" $classes
        cp "$t/$1/classes.dex" "$out/$1.dex"
    }
    d8 d8-debug-api21 21 debug
    d8 d8-api21 21 release
    d8 d8-api24 24 release
    d8 d8-api26 26 release
    d8 d8-api28 28 release
    d8 d8-api30 30 release
    d8 d8-api35 35 release
    r8 r8-api21 21
    r8 r8-api28 28
    # invokedynamic kept as invoke-custom: call sites and method handles.
    rm -rf "$t/nodesugar" && mkdir -p "$t/nodesugar"
    java -cp /opt/sdk/build-tools/37.0/lib/d8.jar com.android.tools.r8.D8 \
        --release --no-desugaring --min-api 26 --lib "$lib" --output "$t/nodesugar" $classes
    cp "$t/nodesugar/classes.dex" "$out/d8-nodesugar-api26.dex"
    # Version 040 (D8 caps at 039) and hidden API data, derived by dexpatch.py.
    python3 -I dexpatch.py version "$out/d8-api30.dex" "$out/v040.dex" 040
    python3 -I dexpatch.py hiddenapi "$out/d8-api28.dex" "$out/hiddenapi.dex"
    for f in "$out"/*.dex; do
        (cd "$out" && dexdump -a -d -f -h "$(basename "$f")" >"$(basename "$f").dexdump.txt" 2>&1)
    done
    echo "dex: $(ls "$out"/*.dex | wc -l) files"
}

# The 041 containers. D8 splits a program into several DEX files only past
# 65,536 method references, so the input is generated: 66 classes of 1,000
# native methods (no code items; names shared across classes, so the file
# stays small). D8's container experiment packs the files into one 041
# container; built again without it, the same input gives the separate files
# the container is compared with. dexdump lists each container entry's header.
#
# `calls.dex` is the same program with code calling across the entries:
# `Head` and `Tail`, which D8 places in the first entry, call `Big65.back`,
# in the second, which calls `Head.base` back; `Big65` returns the string
# `Tail.name` returns, and one of its own. dexdump lists its entries'
# headers, and every method with code with its disassembly.
stage_container() {
    t=$(scratch container)
    out=/samples/container
    mkdir -p "$out" "$t/src/gen" "$t/classes" "$t/one" "$t/split" \
        "$t/calls/src/gen" "$t/calls/classes" "$t/calls/one"
    i=0
    while [ $i -lt 66 ]; do
        {
            echo "package gen;"
            echo "public class Big$i {"
            k=0
            while [ $k -lt 1000 ]; do
                echo "    public static native void m$k();"
                k=$((k + 1))
            done
            echo "}"
        } >"$t/src/gen/Big$i.java"
        i=$((i + 1))
    done
    javac --release 11 -nowarn -d "$t/classes" "$t"/src/gen/*.java
    classes=$(find "$t/classes" -name '*.class' | sort)
    lib=/opt/sdk/platforms/android-36/android.jar
    java -Dcom.android.tools.r8.dexContainerExperiment=true \
        -cp /opt/sdk/build-tools/37.0/lib/d8.jar com.android.tools.r8.D8 \
        --release --min-api 35 --lib "$lib" --output "$t/one" $classes 2>&1 | grep -v 'Forcing container' || true
    java -cp /opt/sdk/build-tools/37.0/lib/d8.jar com.android.tools.r8.D8 \
        --release --min-api 35 --lib "$lib" --output "$t/split" $classes
    cp "$t/one/classes.dex" "$out/container.dex"
    cp "$t/split/classes.dex" "$out/split1.dex"
    cp "$t/split/classes2.dex" "$out/split2.dex"
    ls "$t/one" "$t/split"
    # The calling program: the same classes, `Big65` with a method of code.
    cp "$t"/src/gen/*.java "$t/calls/src/gen/"
    sed -i 's|^}$|    public static int back(int x) { return Head.base() + x; }\n    public static String same() { return "tail"; }\n    public static String own() { return "back"; }\n}|' \
        "$t/calls/src/gen/Big65.java"
    cat >"$t/calls/src/gen/Head.java" <<'JAVA'
package gen;
public class Head {
    public static int start(int x) {
        return Tail.twice(Big65.back(x)) + 1;
    }
    public static int base() {
        return 7;
    }
}
JAVA
    cat >"$t/calls/src/gen/Tail.java" <<'JAVA'
package gen;
public class Tail {
    public static int twice(int x) {
        return x * 2 + Head.base();
    }
    public String name() {
        return "tail";
    }
}
JAVA
    javac --release 11 -nowarn -d "$t/calls/classes" "$t"/calls/src/gen/*.java
    classes=$(find "$t/calls/classes" -name '*.class' | sort)
    java -Dcom.android.tools.r8.dexContainerExperiment=true \
        -cp /opt/sdk/build-tools/37.0/lib/d8.jar com.android.tools.r8.D8 \
        --release --min-api 35 --lib "$lib" --output "$t/calls/one" $classes 2>&1 | grep -v 'Forcing container' || true
    cp "$t/calls/one/classes.dex" "$out/calls.dex"
    # The file header of each entry only (the class listing runs to 12 MB).
    for f in container calls; do
        (cd "$out" && dexdump -f "$f.dex" 2>&1 | grep -E \
            '^(Opened|magic|checksum|signature|container_size|file_size|header_size|header_off|link_|string_ids|type_ids|proto_ids|field_ids|method_ids|class_defs|data_)' \
            >"$f.dex.dexdump-f.txt")
    done
    # Each class with the methods that have code, disassembled: the natives
    # are left out, each listed as `code : (none)`.
    (cd "$out" && dexdump -d calls.dex 2>&1 | python3 -I /w/dexcode.py \
        >calls.dex.dexdump-code.txt)
    echo "container: $(grep -c Opened "$out/container.dex.dexdump-f.txt") entries"
    echo "calls: $(grep -c Opened "$out/calls.dex.dexdump-f.txt") entries"
}

# ZIP archives from an independent writer (Python's zipfile), with the
# unzip -Zv listing of each.
stage_zip() {
    out=/samples/zip
    mkdir -p "$out"
    python3 -I zips.py "$out"
    # ZIP64 end records with every classic end field saturated (APPNOTE
    # 4.4.1.4: 0xFFFF and 0xFFFFFFFF mean "see the ZIP64 record"), so a
    # reader has to follow them: Info-ZIP's forced ZIP64, then the
    # classic record's fields set to the escape values.
    t=$(scratch zip64)
    head -c 3000 /dev/zero >"$t/zeros.bin"
    printf 'zip64 entry\n' >"$t/note.txt"
    (cd "$t" && touch -d 2020-01-02T03:04:06 zeros.bin note.txt && TZ=UTC zip -q -X -fz zip64.zip note.txt zeros.bin)
    python3 -I - "$t/zip64.zip" "$out/zip64.zip" <<'PY'
import struct, sys
b = bytearray(open(sys.argv[1], "rb").read())
e = b.rfind(b"PK\x05\x06")
struct.pack_into("<HHIi", b, e + 8, 0xFFFF, 0xFFFF, 0xFFFFFFFF, -1)
open(sys.argv[2], "wb").write(bytes(b))
PY
    for f in "$out"/*.zip; do
        (cd "$out" && unzip -Zv "$(basename "$f")" >"$(basename "$f").unzip.txt")
    done
    echo "zip: $(ls "$out"/*.zip | wc -l) archives"
}

# Binary XML: an app with no code linked by aapt2 against android-36 (the
# manifest in a UTF-16 string pool, layouts, an animation, a drawable and a
# text resource in UTF-8 pools), and tampered copies of its documents
# (axmltamper.py) packed into a copy of the APK. Each document has its
# aapt2 dump xmltree listing: <apk>.xmltree.txt for the manifest,
# <apk>@<entry path with / as @>.xmltree.txt for an entry, and
# <apk>@tamper@<case>.xml.xmltree.txt with aapt2's diagnostics beside it in
# .xmltree.err.
stage_axml() {
    t=$(scratch axml)
    out=/samples/axml
    rm -rf "$out"
    mkdir -p "$out" "$t/tamper/tamper"
    aapt2 compile --dir axml/res -o "$t/res.zip"
    aapt2 link -I /opt/sdk/platforms/android-36/android.jar --manifest axml/AndroidManifest.xml \
        --min-sdk-version 21 --target-sdk-version 36 -o "$t/axml.apk" "$t/res.zip"
    (cd "$t" && touch -d 2020-01-02T03:04:06 axml.apk)
    zipalign -f 4 "$t/axml.apk" "$out/axml.apk"
    unzip -q -o -d "$t/x" "$out/axml.apk"
    python3 -I axmltamper.py "$t/x/AndroidManifest.xml" "$t/x/res/layout/main.xml" "$t/tamper/tamper"
    cp "$out/axml.apk" "$t/tamper.apk"
    (cd "$t/tamper" && touch -d 2020-01-02T03:04:06 tamper/*.xml && TZ=UTC zip -q -X -0 -r "$t/tamper.apk" tamper)
    cp "$t/tamper.apk" "$out/tamper.apk"
    (
        cd "$out"
        aapt2 dump xmltree --file AndroidManifest.xml axml.apk >axml.apk.xmltree.txt
        for e in $(unzip -Z1 axml.apk | grep '^res/.*\.xml$'); do
            aapt2 dump xmltree --file "$e" axml.apk >"axml.apk@$(echo "$e" | tr / @).xmltree.txt"
        done
        for e in $(unzip -Z1 tamper.apk | grep '^tamper/.*\.xml$'); do
            f="tamper.apk@$(echo "$e" | tr / @).xmltree"
            aapt2 dump xmltree --file "$e" tamper.apk >"$f.txt" 2>"$f.err" || true
        done
        unzip -Zv axml.apk >axml.apk.unzip.txt
    )
    echo "axml: $(ls "$out"/*.xmltree.txt | wc -l) listings"
}

# Resource tables: the app under arsc/ (values in many configurations, a
# drawable per density, styles, attributes, arrays, plurals, an
# overlayable) linked by aapt2 four ways: plain (minimum SDK 21), sparse
# types (32, --enable-sparse-encoding), compact entries with 16-bit offsets
# (34, --enable-compact-entries), and as a shared library (--shared-lib).
# Each APK has its aapt2 dump resources and dump badging listings.
stage_arsc() {
    t=$(scratch arsc)
    out=/samples/arsc
    rm -rf "$out"
    mkdir -p "$out"
    cp -r arsc/res "$t/res"
    # One 2x2 PNG per density, its colour the density's index.
    python3 -I - "$t/res" <<'PY'
import os, struct, sys, zlib
def chunk(t, d):
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
for i, q in enumerate(["ldpi", "mdpi", "tvdpi", "hdpi", "xhdpi", "xxhdpi", "xxxhdpi", "nodpi"]):
    d = os.path.join(sys.argv[1], "drawable-" + q)
    os.makedirs(d, exist_ok=True)
    rows = b"".join(b"\0" + bytes([i * 30, 255 - i * 30, 128, 255]) * 2 for _ in range(2))
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 6, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b"")
    open(os.path.join(d, "icon.png"), "wb").write(png)
PY
    # The public ids name package 0x7f, so the shared library is linked
    # without them.
    mkdir -p "$t/public/values"
    mv "$t/res/values/public.xml" "$t/public/values/public.xml"
    aapt2 compile --dir "$t/res" -o "$t/res.zip"
    aapt2 compile -o "$t" "$t/public/values/public.xml"
    link() {
        name=$1
        shift
        aapt2 link -I /opt/sdk/platforms/android-36/android.jar --manifest arsc/AndroidManifest.xml \
            --target-sdk-version 36 "$@" -o "$t/$name.apk" "$t/res.zip"
        zipalign -f 4 "$t/$name.apk" "$out/$name.apk"
        (
            cd "$out"
            aapt2 dump resources "$name.apk" >"$name.apk.resources.txt"
            aapt2 dump badging "$name.apk" >"$name.apk.badging.txt" 2>&1 || true
        )
    }
    public="$t/values_public.arsc.flat"
    link arsc --min-sdk-version 21 "$public"
    link sparse --min-sdk-version 32 --enable-sparse-encoding "$public"
    link compact --min-sdk-version 34 --enable-compact-entries "$public"
    link shared --min-sdk-version 21 --shared-lib
    echo "arsc: $(ls "$out"/*.apk | wc -l) tables"
}

# The launcher icon: an app whose icon (@mipmap/launcher, icon/) is an
# adaptive icon from Android 8 (mipmap-anydpi-v26: a colour background and
# the raster @drawable/front, at two densities) and a raster before it, at
# two densities, each 2x2 PNG its own colour; linked by aapt2 against
# android-36. Listings: dump resources and dump badging.
stage_icon() {
    t=$(scratch icon)
    out=/samples/icon
    rm -rf "$out"
    mkdir -p "$out"
    cp -r icon/res "$t/res"
    python3 -I - "$t/res" <<'PY'
import os, struct, sys, zlib
def chunk(t, d):
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
for i, (folder, name) in enumerate([
    ("mipmap-mdpi", "launcher"),
    ("mipmap-xxhdpi", "launcher"),
    ("drawable-mdpi", "front"),
    ("drawable-xxxhdpi", "front"),
]):
    d = os.path.join(sys.argv[1], folder)
    os.makedirs(d, exist_ok=True)
    rows = b"".join(b"\0" + bytes([i * 60, 255 - i * 60, 128, 255]) * 2 for _ in range(2))
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 6, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b"")
    open(os.path.join(d, name + ".png"), "wb").write(png)
PY
    aapt2 compile --dir "$t/res" -o "$t/res.zip"
    aapt2 link -I /opt/sdk/platforms/android-36/android.jar --manifest icon/AndroidManifest.xml \
        --min-sdk-version 21 --target-sdk-version 36 -o "$t/linked.apk" "$t/res.zip"
    zipalign -f 4 "$t/linked.apk" "$out/icon.apk"
    (
        cd "$out"
        aapt2 dump resources icon.apk >icon.apk.resources.txt
        aapt2 dump badging icon.apk >icon.apk.badging.txt 2>&1 || true
    )
    echo "icon: built"
}

# The signature schemes: the hello archive signed by apksigner in each form
# its schemes allow, every signature beside its `apksigner verify` listing:
# JAR signing, v2 and v3 alone; an EC key; two JAR and v2 signers; a v3
# lineage rotating from one key to another, with a v3.1 block for API 33
# and later; a v4 signature file; a source stamp; verity digests. The keys
# are generated once into keys/ and kept.
stage_sign() {
    t=$(scratch sign)
    out=/samples/sign
    keys=/samples/build/keys
    rm -rf "$out"
    mkdir -p "$out" "$keys"
    key() {
        k=$1
        shift
        if [ ! -f "$keys/$k.jks" ]; then
            keytool -genkeypair -keystore "$keys/$k.jks" -storepass fixture -keypass fixture \
                -alias fixture -validity 36500 -dname "CN=dexscope $k" "$@" >/dev/null 2>&1
        fi
    }
    key old -keyalg RSA -keysize 2048
    key new -keyalg RSA -keysize 3072
    key ec -keyalg EC -groupname secp256r1
    # apksigner signs a stamp with SHA256withRSA whatever its key.
    key stamp -keyalg RSA -keysize 2048
    ks() {
        echo "--ks $keys/$1.jks --ks-pass pass:fixture --ks-key-alias fixture"
    }
    in=/samples/hello/hello.apk
    # sign <name> <min sdk> <apksigner options>: verified for the same
    # minimum SDK it is signed for.
    sign() {
        name=$1
        min=$2
        shift 2
        # shellcheck disable=SC2068
        apksigner sign $@ --min-sdk-version "$min" --out "$out/$name.apk" "$in"
        (
            cd "$out"
            v4=""
            if [ -f "$name.apk.idsig" ]; then
                v4="--v4-signature-file $name.apk.idsig"
            fi
            # shellcheck disable=SC2086
            apksigner verify --verbose --print-certs --min-sdk-version "$min" $v4 "$name.apk" \
                >"$name.apk.apksigner.txt" 2>&1 || true
            unzip -Zv "$name.apk" >"$name.apk.unzip.txt"
        )
    }
    apksigner rotate --out "$t/lineage" --old-signer $(ks old) --new-signer $(ks new)
    sign v1 21 $(ks old) --v1-signing-enabled true --v2-signing-enabled false \
        --v3-signing-enabled false --v4-signing-enabled false
    sign v2 24 $(ks old) --v1-signing-enabled false --v2-signing-enabled true \
        --v3-signing-enabled false --v4-signing-enabled false
    sign v3 28 $(ks old) --v1-signing-enabled false --v2-signing-enabled false \
        --v3-signing-enabled true --v4-signing-enabled false
    sign ec 21 $(ks ec) --v4-signing-enabled false
    sign multi 21 $(ks old) --v1-signer-name OLD --next-signer $(ks ec) --v1-signer-name EC \
        --v3-signing-enabled false --v4-signing-enabled false
    sign rotated 21 $(ks old) --next-signer $(ks new) --lineage "$t/lineage" \
        --rotation-min-sdk-version 33 --v4-signing-enabled false
    sign v4 24 $(ks old) --v4-signing-enabled true
    sign stamp 21 $(ks old) --stamp-signer $(ks stamp) --v4-signing-enabled false
    sign verity 28 $(ks old) --verity-enabled true --v4-signing-enabled false
    echo "sign: $(ls "$out"/*.apk | wc -l) archives"
}

# The bundles: the resource table app with the hello code built by aapt2 in
# protobuf format into a module, then by bundletool into an AAB carrying a
# baseline profile of that code in its metadata, and into an APK set, each
# with bundletool's listings; the APKs extracted for one device
# packed as an XAPK and an APKM by indexes.py, the base APK signed again
# with its v4 signature beside it (the .idsig adb's incremental install
# reads), with apksigner's verification of the pair.
stage_bundle() {
    t=$(scratch bundle)
    out=/samples/bundle
    keys=/samples/build/keys
    rm -rf "$out"
    mkdir -p "$out" "$t/module/manifest" "$t/module/dex"
    cp -r arsc/res "$t/res"
    rm "$t/res/values/public.xml"
    python3 -I - "$t/res" <<'PY'
import os, struct, sys, zlib
def chunk(t, d):
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
for i, q in enumerate(["ldpi", "mdpi", "hdpi", "xhdpi", "xxhdpi"]):
    d = os.path.join(sys.argv[1], "drawable-" + q)
    os.makedirs(d, exist_ok=True)
    rows = b"".join(b"\0" + bytes([i * 40, 255 - i * 40, 128, 255]) * 2 for _ in range(2))
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 6, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b"")
    open(os.path.join(d, "icon.png"), "wb").write(png)
PY
    aapt2 compile --dir "$t/res" -o "$t/res.zip"
    aapt2 link --proto-format -I /opt/sdk/platforms/android-36/android.jar \
        --manifest bundle/AndroidManifest.xml -o "$t/proto.zip" "$t/res.zip"
    (cd "$t/module" && unzip -q "$t/proto.zip")
    mv "$t/module/AndroidManifest.xml" "$t/module/manifest/AndroidManifest.xml"
    cp /samples/hello/classes.dex "$t/module/dex/classes.dex"
    (cd "$t/module" && find . -exec touch -d 2020-01-02T03:04:06Z {} + && zip -qrX "$t/base.zip" .)
    # UTF-8 output: the container's default charset would print '?' for
    # every non-ASCII character.
    bt() {
        java -Dfile.encoding=UTF-8 -Dstdout.encoding=UTF-8 -jar /opt/bundletool.jar "$@"
    }
    mkdir -p "$t/prof"
    profgen "$t/prof" /samples/hello/classes.dex
    meta=com.android.tools.build.profiles
    bt build-bundle --modules="$t/base.zip" --output="$out/app.aab" \
        --metadata-file="$meta/baseline.prof:$t/prof/baseline.prof" \
        --metadata-file="$meta/baseline.profm:$t/prof/baseline.profm"
    bt build-apks --bundle="$out/app.aab" --output="$out/app.apks" --ks="$keys/old.jks" \
        --ks-pass=pass:fixture --ks-key-alias=fixture --key-pass=pass:fixture
    printf '{"supportedAbis":["arm64-v8a"],"supportedLocales":["en"],"screenDensity":480,"sdkVersion":%s}' 34 >"$t/34.json"
    printf '{"supportedAbis":["armeabi-v7a"],"supportedLocales":["fr"],"screenDensity":160,"sdkVersion":%s}' 21 >"$t/21.json"
    (
        cd "$out"
        bt dump manifest --bundle=app.aab >app.aab.manifest.txt
        bt dump config --bundle=app.aab >app.aab.config.txt
        bt dump resources --bundle=app.aab --values >app.aab.resources.txt
        unzip -Z1 app.aab >app.aab.unzip.txt
        unzip -Z1 app.apks >app.apks.unzip.txt
        for sdk in 21 34; do
            rm -rf "$t/x$sdk"
            bt extract-apks --apks=app.apks --device-spec="$t/$sdk.json" --output-dir="$t/x$sdk" >/dev/null
            (cd "$t/x$sdk" && ls) >"app.apks.extract-$sdk.txt"
        done
    )
    base="$t/x34/base-master_3.apk"
    apksigner sign --ks "$keys/old.jks" --ks-pass pass:fixture --ks-key-alias fixture \
        --key-pass pass:fixture --v4-signing-enabled true --in "$base" --out "$t/signed.apk"
    mv "$t/signed.apk" "$base"
    mv "$t/signed.apk.idsig" "$base.idsig"
    apksigner verify -v --v4-signature-file "$base.idsig" "$base" >"$out/app.xapk.v4.txt"
    python3 -I bundle/indexes.py "$t/x34" "$out"
    (cd "$out" && unzip -Z1 app.xapk >app.xapk.unzip.txt && unzip -Z1 app.apkm >app.apkm.unzip.txt)
    echo "bundle: $(ls "$out" | wc -l) files"
}

# JNI names: a class with native methods (overloads, an underscore, a
# non-ASCII name, a nested class) compiled by javac, whose -h headers name
# the symbols as the JDK mangles them; a C library implementing exactly
# those symbols, built by gcc, with its exported symbols listed by nm.
stage_jni() {
    t=$(scratch jni)
    out=/samples/jni
    rm -rf "$out"
    mkdir -p "$out" "$t/classes" "$t/h" "$t/dex"
    javac --release 8 -nowarn -encoding UTF-8 -d "$t/classes" -h "$t/h" jni/org/dexscope/jni/Native.java
    java -cp /opt/sdk/build-tools/37.0/lib/d8.jar com.android.tools.r8.D8 --release --min-api 21 \
        --output "$t/dex" $(find "$t/classes" -name '*.class' | sort)
    cp "$t/dex/classes.dex" "$out/classes.dex"
    # One empty function per declared symbol.
    {
        echo '#include <jni.h>'
        cat "$t"/h/*.h | grep -A1 '^JNIEXPORT' | grep -v '^--' | paste -d' ' - - \
            | sed 's/;$/ { return 0; }/; s/JNIEXPORT void JNICALL \(.*\) { return 0; }/JNIEXPORT void JNICALL \1 { }/'
    } >"$t/native.c"
    inc=$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")/include
    gcc -shared -fPIC -I"$inc" -I"$inc/linux" -o "$out/libnative.so" "$t/native.c"
    (cd "$out" && nm -D --defined-only libnative.so | awk '{print $3}' | grep '^Java_' | sort >libnative.so.nm.txt)
    echo "jni: $(wc -l <"$out/libnative.so.nm.txt") symbols"
    jni_package "$t" "$inc"
}

# The JNI package: Native and Registered (whose methods no static name
# states) dexed together, beside libnative.so built for arm64-v8a and
# armeabi-v7a by the cross compilers: the static names, and a JNI_OnLoad
# registering registered.txt's table through RegisterNatives, written into
# registered.c from it. Before each library is stripped, the listing
# jni.apk.registered.txt states where each registered function lies in it,
# and jni.apk@lib@<abi>@libnative.so.nm.txt the names it exports.
jni_package() {
    t=$1/apk inc=$2
    out=/samples/jni
    keys=/samples/build/keys
    mkdir -p "$t/classes" "$t/dex" "$t/pack/lib/arm64-v8a" "$t/pack/lib/armeabi-v7a"
    javac --release 8 -nowarn -encoding UTF-8 -d "$t/classes" \
        jni/org/dexscope/jni/Native.java jni/org/dexscope/jni/Registered.java
    java -cp /opt/sdk/build-tools/37.0/lib/d8.jar com.android.tools.r8.D8 --release --min-api 21 \
        --output "$t/dex" $(find "$t/classes" -name '*.class' | sort)
    cp "$t/dex/classes.dex" "$t/pack/classes.dex"
    python3 -I - jni/registered.txt "$t/registered.c" <<'PY'
import sys
from collections import OrderedDict

rows = [line.split() for line in open(sys.argv[1]) if line.strip() and not line.startswith("#")]
C = {"I": "jint", "J": "jlong", "Z": "jboolean", "F": "jfloat", "D": "jdouble", "V": "void"}


def types(descriptor):
    """The C types of a method descriptor's parameters and its result."""
    params, result = descriptor[1:].split(")")
    out, i = [], 0
    while i < len(params):
        if params[i] == "L":
            end = params.index(";", i)
            out.append("jobject")
            i = end + 1
        else:
            out.append(C[params[i]])
            i += 1
    return out, C.get(result, "jobject")


lines = ["#include <jni.h>", ""]
for cls, name, descriptor, function in rows:
    params, result = types(descriptor)
    args = ", ".join(["JNIEnv *env", "jobject self"] + [f"{p} a{i}" for i, p in enumerate(params)])
    numeric = [f"a{i}" for i, p in enumerate(params) if p != "jobject"]
    if result == "void":
        body = ""
    elif result == "jobject":
        body = " return NULL;"
    else:
        body = " return " + (" + ".join(numeric) if numeric else "0") + ";"
    lines.append(f"static {result} {function}({args}) {{ (void)env; (void)self;{body} }}")
classes = OrderedDict()
for cls, name, descriptor, function in rows:
    classes.setdefault(cls, []).append((name, descriptor, function))
for k, (cls, methods) in enumerate(classes.items()):
    lines.append("")
    lines.append(f"static JNINativeMethod methods{k}[] = {{")
    for name, descriptor, function in methods:
        lines.append(f'    {{"{name}", "{descriptor}", (void *){function}}},')
    lines.append("};")
lines += [
    "",
    "JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {",
    "    JNIEnv *env;",
    "    jclass c;",
    "    (void)reserved;",
    "    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;",
]
for k, (cls, methods) in enumerate(classes.items()):
    lines.append(f'    c = (*env)->FindClass(env, "{cls}");')
    lines.append(f"    if (c == NULL || (*env)->RegisterNatives(env, c, methods{k}, {len(methods)}) != 0) return JNI_ERR;")
lines += ["    return JNI_VERSION_1_6;", "}", ""]
open(sys.argv[2], "w").write("\n".join(lines))
PY
    : >"$out/jni.apk.registered.txt"
    for target in arm64-v8a:aarch64-linux-gnu armeabi-v7a:arm-linux-gnueabihf; do
        abi=${target%%:*} triple=${target#*:}
        "$triple-gcc" -shared -fPIC -O2 -nostdlib -I"$inc" -I"$inc/linux" \
            -o "$t/$abi.so" "$1/native.c" "$t/registered.c"
        # Each registered function's address, its Thumb bit included as the
        # table holds it.
        while read -r cls name descriptor function; do
            case $cls in '#'* | '') continue ;; esac
            address=$("$triple-nm" "$t/$abi.so" | awk -v f="$function" '$3 == f {print $1}')
            echo "$abi $cls $name $descriptor 0x$address" >>"$out/jni.apk.registered.txt"
        done <jni/registered.txt
        "$triple-nm" -D --defined-only "$t/$abi.so" | awk '{print $3}' | sort \
            >"$out/jni.apk@lib@$abi@libnative.so.nm.txt"
        "$triple-strip" --strip-unneeded -o "$t/pack/lib/$abi/libnative.so" "$t/$abi.so"
    done
    aapt2 link -I /opt/sdk/platforms/android-36/android.jar --manifest jni/AndroidManifest.xml \
        --min-sdk-version 21 --target-sdk-version 36 -o "$t/linked.apk"
    cp "$t/linked.apk" "$t/packed.apk"
    (
        cd "$t/pack"
        touch -d 2020-01-02T03:04:06 classes.dex lib lib/* lib/*/libnative.so
        TZ=UTC zip -q -X "$t/packed.apk" classes.dex
        TZ=UTC zip -q -X -0 "$t/packed.apk" lib/arm64-v8a/libnative.so lib/armeabi-v7a/libnative.so
    )
    zipalign -p -f 4 "$t/packed.apk" "$t/aligned.apk"
    apksigner sign --ks "$keys/hello.jks" --ks-pass pass:fixture --min-sdk-version 21 \
        --out "$out/jni.apk" "$t/aligned.apk"
    rm -f "$out/jni.apk.idsig"
    list_apk "$out/jni.apk"
    (cd "$t/pack" && dexdump -a -d -f -h classes.dex >"$out/jni.apk@classes.dex.dexdump.txt" 2>&1)
    echo "jni: package built"
}

# Kotlin metadata: kotlin/App.kt compiled by kotlinc, dexed by D8 and by
# R8 keeping the metadata; the metadata of every class listed by
# kotlin-metadata-jvm (kotlin/Dump.kt) and the dexdump listing beside each
# DEX file.
stage_kotlin() {
    t=$(scratch kotlin)
    out=/samples/kotlin
    rm -rf "$out"
    mkdir -p "$out" "$t/classes" "$t/dump" "$t/d8" "$t/r8"
    lib=/opt/kotlinc/lib
    kotlinc -nowarn -jvm-target 1.8 -Xlambdas=class -d "$t/classes" kotlin/App.kt kotlin/Multi1.kt kotlin/Multi2.kt 2>/dev/null
    kotlinc -nowarn -cp "$lib/kotlin-metadata-jvm.jar" -d "$t/dump" kotlin/Dump.kt 2>/dev/null
    classes=$(find "$t/classes" -name '*.class' | sort)
    java -cp /opt/sdk/build-tools/37.0/lib/d8.jar com.android.tools.r8.D8 --release --min-api 21 \
        --lib /opt/sdk/platforms/android-36/android.jar --classpath "$lib/kotlin-stdlib.jar" \
        --output "$t/d8" $classes
    cp "$t/d8/classes.dex" "$out/d8.dex"
    printf '%s\n' '-keep class org.dexscope.kt.** { *; }' '-keep class kotlin.Metadata { *; }' \
        '-keepattributes RuntimeVisibleAnnotations,InnerClasses,EnclosingMethod,Signature' '-dontwarn **' >"$t/rules"
    java -cp /opt/sdk/build-tools/37.0/lib/d8.jar com.android.tools.r8.R8 --release --min-api 21 \
        --lib /opt/sdk/platforms/android-36/android.jar --pg-conf "$t/rules" \
        --output "$t/r8" $classes "$lib/kotlin-stdlib.jar"
    cp "$t/r8/classes.dex" "$out/r8.dex"
    list_dex "$out/d8.dex"
    list_dex "$out/r8.dex"
    cp="$t/dump:$lib/kotlin-metadata-jvm.jar:$lib/kotlin-stdlib.jar"
    java -cp "$cp:$t/classes" DumpKt "$t/classes" >"$out/d8.dex.metadata.txt"
    # R8 also keeps kotlin.Metadata itself, which carries metadata.
    java -cp "$cp:$t/classes" DumpKt "$t/classes" kotlin/Metadata >"$out/r8.dex.metadata.txt"
    echo "kotlin: $(grep -c '^class' "$out/d8.dex.metadata.txt") classes with metadata"
}

# Layouts: layout/res linked by aapt2 (an include of a merge layout, a
# style, dimension, string and id references, a <view> with a class, a table,
# a grid and a relative layout, a landscape variant with its own dimension and
# a density variant), with aapt2's listing of each layout file the package
# holds, named by its path in the package, and of the resource table.
stage_layout() {
    t=$(scratch layout)
    out=/samples/layout
    rm -rf "$out"
    mkdir -p "$out"
    aapt2 compile --dir layout/res -o "$t/res.zip"
    aapt2 link -I /opt/sdk/platforms/android-36/android.jar --manifest layout/AndroidManifest.xml \
        --min-sdk-version 21 --target-sdk-version 36 -o "$t/layout.apk" "$t/res.zip"
    zipalign -f 4 "$t/layout.apk" "$out/layout.apk"
    (
        cd "$out"
        aapt2 dump resources layout.apk >layout.apk.resources.txt
        for f in $(unzip -Z1 layout.apk | grep '^res/layout' | sort); do
            aapt2 dump xmltree --file "$f" layout.apk >"layout.apk@$(echo "$f" | tr / @).xmltree.txt"
        done
    )
    echo "layout: built"
}

# The manifest: an app whose manifest states every element the package
# layer reads (manifest/AndroidManifest.xml), linked by aapt2 against
# android-36 with its resources (a label, an icon, a network security config,
# an app widget's XML). Its component classes (manifest/src) are dexed by D8
# into two files, classes.dex and classes2.dex, as a multidex build splits
# them; one service names a class neither defines. A library exporting the
# JNI symbol of Main.ping is stored uncompressed and page-aligned under
# lib/x86_64/, as extractNativeLibs="false" needs. Signed with the hello key
# (JAR signing, v2 and v3). Listings: unzip, badging, the manifest's xmltree,
# apksigner, and dexdump of each DEX file.
stage_manifest() {
    t=$(scratch manifest)
    out=/samples/manifest
    keys=/samples/build/keys
    rm -rf "$out"
    mkdir -p "$out" "$t/res/drawable" "$t/classes" "$t/dex1" "$t/dex2" "$t/pack/lib/x86_64"
    cp -r manifest/res/. "$t/res/"
    # A 2x2 PNG icon.
    python3 -I - "$t/res/drawable/icon.png" <<'PY'
import struct, sys, zlib
def chunk(t, d):
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
rows = b"".join(b"\0" + bytes([40, 90, 140, 255]) * 2 for _ in range(2))
png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 6, 0, 0, 0))
png += chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b"")
open(sys.argv[1], "wb").write(png)
PY
    aapt2 compile --dir "$t/res" -o "$t/res.zip"
    aapt2 link -I /opt/sdk/platforms/android-36/android.jar --manifest manifest/AndroidManifest.xml \
        -o "$t/linked.apk" "$t/res.zip"
    javac --release 8 -nowarn -cp /opt/sdk/platforms/android-36/android.jar -d "$t/classes" \
        $(find manifest/src -name '*.java' | sort) 2>&1 | grep -v '^warning\|^Note:' || true
    c="$t/classes/org/dexscope/manifest"
    d8() {
        dir=$1
        shift
        java -cp /opt/sdk/build-tools/37.0/lib/d8.jar com.android.tools.r8.D8 --release --min-api 21 \
            --lib /opt/sdk/platforms/android-36/android.jar --output "$dir" "$@"
    }
    d8 "$t/dex1" "$c/App.class" "$c/Main.class" "$c/Factory.class" "$c/Probe.class"
    d8 "$t/dex2" "$c/Sync.class" "$c/Widget.class" "$c/Store.class"
    cp "$t/dex1/classes.dex" "$t/pack/classes.dex"
    cp "$t/dex2/classes.dex" "$t/pack/classes2.dex"
    printf '%s\n' '#include <jni.h>' \
        'JNIEXPORT jint JNICALL Java_org_dexscope_manifest_Main_ping(JNIEnv *env, jobject self) { return 0; }' \
        >"$t/native.c"
    inc=$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")/include
    gcc -shared -fPIC -I"$inc" -I"$inc/linux" -o "$t/pack/lib/x86_64/libmanifest.so" "$t/native.c"
    cp "$t/linked.apk" "$t/packed.apk"
    (
        cd "$t/pack"
        touch -d 2020-01-02T03:04:06 classes.dex classes2.dex lib lib/x86_64 lib/x86_64/libmanifest.so
        TZ=UTC zip -q -X "$t/packed.apk" classes.dex classes2.dex
        TZ=UTC zip -q -X -0 "$t/packed.apk" lib/x86_64/libmanifest.so
    )
    zipalign -p -f 4 "$t/packed.apk" "$t/aligned.apk"
    apksigner sign --ks "$keys/hello.jks" --ks-pass pass:fixture --min-sdk-version 21 \
        --out "$out/manifest.apk" "$t/aligned.apk"
    rm -f "$out/manifest.apk.idsig"
    cp "$t/pack/classes.dex" "$out/classes.dex"
    cp "$t/pack/classes2.dex" "$out/classes2.dex"
    list_apk "$out/manifest.apk"
    list_dex "$out/classes.dex"
    list_dex "$out/classes2.dex"
    echo "manifest: built"
}

# ART profiles: androidx's ProfileTranscoder (copied under profile/src, with
# stubs for the Android classes it names) writes fixed data about the JNI
# fixture's DEX file as a baseline profile (010), a device profile (015) and
# a .dm holding it, lists the data, and reads the baseline profile back.
stage_profile() {
    out=/samples/profile
    rm -rf "$out"
    mkdir -p "$out"
    profgen "$out" /samples/jni/classes.dex
    echo "profile: $(ls "$out" | wc -l) files"
}

# Runs ProfileGen (profile/src) into the directory $1 over the DEX files
# that follow it.
profgen() {
    c=$(scratch profgen)
    mkdir -p "$c"
    javac --release 11 -nowarn -d "$c" $(find profile/src -name '*.java' | sort) 2>&1 | grep -v '^Note:' || true
    dir=$1
    shift
    java -cp "$c" androidx.profileinstaller.ProfileGen "$1" "$dir" ${2:-}
}

# The app: an activity (app/src) reaching framework calls whose effects a
# model states (System.exit, alone in a method that never returns and behind
# a test, Runtime.halt, Objects.requireNonNull of null and of an object,
# String and StringBuilder, a switch on a string), calls of methods that
# need a permission (one the manifest declares, one it does not, a
# conditional one, one named by an intent or a URI argument) and a class
# hierarchy whose values meet (an ArrayList and a LinkedList, null and a
# list), with virtual calls on an exact-type receiver, a final class, a base
# and an interface. Far, the subclass of a class of classes.dex, is dexed
# alone into classes2.dex, as a multidex build splits a program. Linked by
# aapt2, signed with the hello key. Beside the package: both DEX files, the
# program dexed whole in debug mode (line numbers and local names) and by R8
# (renamed, not inlined, Main kept), each with its dexdump listing. The
# package ships a baseline profile of both DEX files where the Android
# Gradle plugin puts one (assets/dexopt/baseline.prof and its metadata),
# listed beside it (app.apk.profile.txt).
stage_app() {
    t=$(scratch app)
    out=/samples/app
    keys=/samples/build/keys
    lib=/opt/sdk/platforms/android-36/android.jar
    rm -rf "$out"
    mkdir -p "$out" "$t/classes" "$t/dex1" "$t/dex2" "$t/debug" "$t/r8" "$t/pack"
    javac --release 8 -g -nowarn -cp "$lib" -d "$t/classes" $(find app/src -name '*.java' | sort) 2>&1 |
        grep -v '^warning\|^Note:' || true
    c="$t/classes/org/dexscope/app"
    d8() { # output mode arguments...
        dir=$1 mode=$2
        shift 2
        java -cp /opt/sdk/build-tools/37.0/lib/d8.jar com.android.tools.r8.D8 --"$mode" --min-api 21 \
            --lib "$lib" --output "$dir" "$@"
    }
    d8 "$t/dex1" release $(find "$c" -name '*.class' ! -name 'Far.class' | sort)
    d8 "$t/dex2" release --classpath "$t/classes" "$c/Far.class"
    d8 "$t/debug" debug $(find "$c" -name '*.class' | sort)
    printf '%s\n' '-keep class org.dexscope.app.Main { *; }' '-dontoptimize' '-dontwarn **' >"$t/rules"
    java -cp /opt/sdk/build-tools/37.0/lib/d8.jar com.android.tools.r8.R8 --release --min-api 21 \
        --lib "$lib" --pg-conf "$t/rules" --output "$t/r8" $(find "$c" -name '*.class' | sort)
    aapt2 link -I "$lib" --manifest app/AndroidManifest.xml --min-sdk-version 21 \
        --target-sdk-version 36 -o "$t/linked.apk"
    cp "$t/dex1/classes.dex" "$t/pack/classes.dex"
    cp "$t/dex2/classes.dex" "$t/pack/classes2.dex"
    mkdir -p "$t/prof" "$t/pack/assets/dexopt"
    profgen "$t/prof" "$t/pack/classes.dex" "$t/pack/classes2.dex"
    cp "$t/prof/baseline.prof" "$t/prof/baseline.profm" "$t/pack/assets/dexopt/"
    cp "$t/linked.apk" "$t/packed.apk"
    (
        cd "$t/pack"
        touch -d 2020-01-02T03:04:06 classes.dex classes2.dex assets/dexopt/baseline.prof assets/dexopt/baseline.profm
        TZ=UTC zip -q -X "$t/packed.apk" classes.dex classes2.dex assets/dexopt/baseline.prof assets/dexopt/baseline.profm
    )
    zipalign -p -f 4 "$t/packed.apk" "$t/aligned.apk"
    apksigner sign --ks "$keys/hello.jks" --ks-pass pass:fixture --min-sdk-version 21 \
        --out "$out/app.apk" "$t/aligned.apk"
    rm -f "$out/app.apk.idsig"
    cp "$t/pack/classes.dex" "$out/classes.dex"
    cp "$t/pack/classes2.dex" "$out/classes2.dex"
    cp "$t/prof/profile.txt" "$out/app.apk.profile.txt"
    cp "$t/debug/classes.dex" "$out/debug.dex"
    cp "$t/r8/classes.dex" "$out/r8.dex"
    list_apk "$out/app.apk"
    for f in classes classes2 debug r8; do
        list_dex "$out/$f.dex"
    done
    echo "app: built"
}

# The textkit library of ours (library/textkit) and an application bundling
# it (library/app), for recognising third-party code by its labels. The
# library is published three ways, each as an analyst would ingest it: a
# Maven JAR carrying its POM (META-INF/maven), an AAR with the POM beside it,
# the three as a Maven repository lays them out (textkit-repo.zip), and the
# library dexed alone in release mode (textkit.dex). The application
# is dexed with the library twice: by D8, which keeps every library body as
# it is (libapp-d8.dex), and by R8 optimizing, which inlines, merges and
# renames the library's code (libapp-r8.dex, with R8's mapping of every
# renamed class and method, libapp-r8.mapping.txt). libapp.apk ships the R8
# output, signed with the hello key. Each DEX file has its dexdump listing.
stage_library() {
    t=$(scratch library)
    out=/samples/library
    keys=/samples/build/keys
    lib=/opt/sdk/platforms/android-36/android.jar
    coords=org.dexscope/textkit
    rm -rf "$out"
    mkdir -p "$out" "$t/lib" "$t/app" "$t/jar/META-INF/maven/$coords" "$t/aar" "$t/dex" "$t/d8" "$t/r8" "$t/pack"
    javac --release 8 -nowarn -cp "$lib" -d "$t/lib" $(find library/textkit -name '*.java' | sort)
    javac --release 8 -nowarn -cp "$lib:$t/lib" -d "$t/app" $(find library/app -name '*.java' | sort)
    cp -r "$t/lib/org" "$t/jar/"
    cp library/pom.xml "$t/jar/META-INF/maven/$coords/pom.xml"
    printf 'groupId=org.dexscope\nartifactId=textkit\nversion=1.2.0\n' >"$t/jar/META-INF/maven/$coords/pom.properties"
    printf 'Manifest-Version: 1.0\nCreated-By: apkscope fixtures\n\n' >"$t/jar/META-INF/MANIFEST.MF"
    (
        cd "$t/jar"
        find . -exec touch -d 2020-01-02T03:04:06Z {} +
        find META-INF/MANIFEST.MF >"$t/jar.list"
        find . -type f ! -path ./META-INF/MANIFEST.MF | sed 's|^\./||' | sort >>"$t/jar.list"
        TZ=UTC zip -q -X -D "$out/textkit-1.2.0.jar" -@ <"$t/jar.list"
    )
    cp library/pom.xml "$out/textkit-1.2.0.pom"
    cp "$t/jar/META-INF/MANIFEST.MF" "$t/aar/MANIFEST.MF"
    (
        cd "$t/lib"
        find . -exec touch -d 2020-01-02T03:04:06Z {} +
        find . -type f | sed 's|^\./||' | sort | TZ=UTC zip -q -X -D "$t/aar/classes.jar" -@
    )
    cp library/aar-manifest.xml "$t/aar/AndroidManifest.xml"
    : >"$t/aar/R.txt"
    (
        cd "$t/aar"
        touch -d 2020-01-02T03:04:06Z AndroidManifest.xml classes.jar R.txt
        TZ=UTC zip -q -X "$out/textkit-1.2.0.aar" AndroidManifest.xml classes.jar R.txt
    )
    # The three artifacts as a Maven repository lays them out, under the
    # coordinates' directory, so the POM arrives beside the AAR it describes.
    mkdir -p "$t/repo/org/dexscope/textkit/1.2.0"
    cp "$out/textkit-1.2.0.pom" "$out/textkit-1.2.0.aar" "$out/textkit-1.2.0.jar" \
        "$t/repo/org/dexscope/textkit/1.2.0/"
    (
        cd "$t/repo"
        find . -exec touch -d 2020-01-02T03:04:06Z {} +
        find . -type f | sed 's|^\./||' | sort | TZ=UTC zip -q -X -D "$out/textkit-repo.zip" -@
    )
    java -cp /opt/sdk/build-tools/37.0/lib/d8.jar com.android.tools.r8.D8 --release --min-api 21 \
        --lib "$lib" --output "$t/dex" $(find "$t/lib" -name '*.class' | sort)
    cp "$t/dex/classes.dex" "$out/textkit.dex"
    classes=$(find "$t/app" "$t/lib" -name '*.class' | sort)
    java -cp /opt/sdk/build-tools/37.0/lib/d8.jar com.android.tools.r8.D8 --release --min-api 21 \
        --lib "$lib" --output "$t/d8" $classes
    cp "$t/d8/classes.dex" "$out/libapp-d8.dex"
    printf '%s\n' '-keep class org.dexscope.libapp.Main { public static void main(java.lang.String[]); }' \
        '-dontwarn **' "-printmapping $t/mapping.txt" >"$t/rules"
    java -cp /opt/sdk/build-tools/37.0/lib/d8.jar com.android.tools.r8.R8 --release --min-api 21 \
        --lib "$lib" --pg-conf "$t/rules" --output "$t/r8" $classes
    cp "$t/r8/classes.dex" "$out/libapp-r8.dex"
    # The mapping without its header comments, which name the compiler's
    # build and would change with nothing else.
    grep -v '^#' "$t/mapping.txt" >"$out/libapp-r8.mapping.txt"
    aapt2 link -I "$lib" --manifest library/AndroidManifest.xml --min-sdk-version 21 \
        --target-sdk-version 36 -o "$t/linked.apk"
    cp "$t/r8/classes.dex" "$t/pack/classes.dex"
    cp "$t/linked.apk" "$t/packed.apk"
    (cd "$t/pack" && touch -d 2020-01-02T03:04:06 classes.dex && TZ=UTC zip -q -X "$t/packed.apk" classes.dex)
    zipalign -p -f 4 "$t/packed.apk" "$t/aligned.apk"
    apksigner sign --ks "$keys/hello.jks" --ks-pass pass:fixture --min-sdk-version 21 \
        --out "$out/libapp.apk" "$t/aligned.apk"
    rm -f "$out/libapp.apk.idsig"
    list_apk "$out/libapp.apk"
    for f in textkit libapp-d8 libapp-r8; do
        list_dex "$out/$f.dex"
    done
    echo "library: built"
}

stages=${*:-hello dex container zip axml arsc icon sign bundle jni kotlin layout profile manifest app library}
for s in $stages; do
    "stage_$s"
done
