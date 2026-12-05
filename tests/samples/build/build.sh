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

# Records the dexdump listing of a DEX file, beside it.
list_dex() {
    (
        cd "$(dirname "$1")"
        f=$(basename "$1")
        dexdump -f -h -d "$f" >"$f.dexdump.txt" 2>&1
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

# The 041 container. D8 splits a program into several DEX files only past
# 65,536 method references, so the input is generated: 66 classes of 1,000
# native methods (no code items; names shared across classes, so the file
# stays small). D8's container experiment packs the files into one 041
# container; built again without it, the same input gives the separate files
# the container is compared with. dexdump lists each container entry's header.
stage_container() {
    t=$(scratch container)
    out=/samples/container
    mkdir -p "$out" "$t/src/gen" "$t/classes" "$t/one" "$t/split"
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
    # The file header of each entry only (the class listing runs to 12 MB).
    (cd "$out" && dexdump -f container.dex 2>&1 | grep -E \
        '^(Opened|magic|checksum|signature|container_size|file_size|header_size|header_off|link_|string_ids|type_ids|proto_ids|field_ids|method_ids|class_defs|data_)' \
        >container.dex.dexdump-f.txt)
    echo "container: $(grep -c Opened "$out/container.dex.dexdump-f.txt") entries"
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
# protobuf format into a module, then by bundletool into an AAB and an APK
# set, each with bundletool's listings; the APKs extracted for one device
# packed as an XAPK and an APKM by indexes.py.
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
    bt build-bundle --modules="$t/base.zip" --output="$out/app.aab"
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
}

# Kotlin metadata: kotlin/App.kt compiled by kotlinc, dexed by D8 and by
# R8 keeping the metadata; the metadata of every class listed by
# kotlin-metadata-jvm (kotlin/Dump.kt) beside each DEX file.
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
    cp="$t/dump:$lib/kotlin-metadata-jvm.jar:$lib/kotlin-stdlib.jar"
    java -cp "$cp:$t/classes" DumpKt "$t/classes" >"$out/d8.dex.metadata.txt"
    # R8 also keeps kotlin.Metadata itself, which carries metadata.
    java -cp "$cp:$t/classes" DumpKt "$t/classes" kotlin/Metadata >"$out/r8.dex.metadata.txt"
    echo "kotlin: $(grep -c '^class' "$out/d8.dex.metadata.txt") classes with metadata"
}

# Layouts: layout/res linked by aapt2 (an include of a merge layout, a
# style, dimension, string and id references, a <view> with a class), with
# aapt2's listing of each layout and of the resource table.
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
        for l in main row; do
            aapt2 dump xmltree --file "res/layout/$l.xml" layout.apk >"layout.apk@res@layout@$l.xml.xmltree.txt"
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
    t=$(scratch profile)
    out=/samples/profile
    rm -rf "$out"
    mkdir -p "$out" "$t/classes"
    javac --release 11 -nowarn -d "$t/classes" $(find profile/src -name '*.java' | sort) 2>&1 | grep -v '^Note:' || true
    java -cp "$t/classes" androidx.profileinstaller.ProfileGen /samples/jni/classes.dex "$out"
    echo "profile: $(ls "$out" | wc -l) files"
}

stages=${*:-hello dex container zip axml arsc sign bundle jni kotlin layout profile manifest}
for s in $stages; do
    "stage_$s"
done
