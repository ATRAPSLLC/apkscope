#!/bin/sh
# Builds the .NET fixtures, by stage. Runs inside the image of the
# Dockerfile beside this script, started by `../run.sh dotnet [stage...]`:
# /w is tests/samples/build (read-only), /samples is tests/samples/. With no
# stage, every stage runs.
#
#   sh /w/dotnet/build.sh [store] [nuget]
#
# store: the assembly store fixtures under tests/samples/store/, the app in
# app/ published in Release with each .NET SDK for one ABI, its store files
# extracted from the APK. For each build <name>, /samples/store/ receives:
#   <name>/<path in the APK>   every store file of the APK
#   <name>.members.txt         the APK's member names
#   <name>.inputs.txt          per assembly the store holds: its name and the
#                              sha256 of the file the build packed into the
#                              store, before compression
#   <name>.workloads.txt       the SDK and its Android workload
#
# nuget: the Dexscope.TextKit package of ours (textkit/) and an application
# bundling it (libapp/), under tests/samples/nuget/:
#   Dexscope.TextKit.1.2.0.nupkg  the package `dotnet pack` makes, its random
#                                 part name, ids and times made fixed (nupkg.py)
#   libapp.zip                    the application published framework-
#                                 dependent, restored from a feed holding only
#                                 the package: its assembly and the package's
#                                 Dexscope.TextKit.dll, as the package carries it
#   libapp.zip.unzip.txt          the archive's listing
#   identity.txt                  the sha256 of the package's assembly as the
#                                 package carries it and as the application
#                                 does
set -eu
export DOTNET_CLI_HOME=/tmp/home NUGET_PACKAGES=/tmp/nuget DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=1
mkdir -p "$DOTNET_CLI_HOME" "$NUGET_PACKAGES"

# Publishes the app with SDK $2 for target framework $3 and runtime $4, with
# the remaining arguments as extra MSBuild arguments, as build $1.
build() {
    name=$1 sdk=$2 tfm=$3 rid=$4
    shift 4
    t=/tmp/build/store/$name
    rm -rf "$t"
    mkdir -p "$t"
    cp -r /w/dotnet/app/. "$t/"
    printf '{"sdk":{"version":"%s","rollForward":"disable"}}' "$sdk" >"$t/global.json"
    # The target framework, for every evaluation (restore included).
    printf '<Project>\n  <PropertyGroup>\n    <TargetFramework>%s</TargetFramework>\n  </PropertyGroup>\n</Project>\n' \
        "$tfm" >"$t/Directory.Build.props"
    (
        cd "$t"
        if ! dotnet publish Store.csproj -c Release -r "$rid" \
            -p:AndroidSdkDirectory=/opt/android -p:RestoreConfigFile=/opt/nuget/NuGet.Config \
            "$@" -o pub >publish.log 2>&1; then
            tail -60 publish.log
            exit 1
        fi
        { dotnet --version && dotnet workload list; } >"$out/$name.workloads.txt" 2>&1
    ) || { echo "store $name: build failed"; exit 1; }
    apk=$(ls "$t"/pub/*-Signed.apk | head -1)
    unzip -Z1 "$apk" | sort >"$out/$name.members.txt"
    mkdir -p "$out/$name"
    unzip -Z1 "$apk" | grep -E '^(assemblies/assemblies[^/]*\.(blob|manifest)|lib/[^/]+/lib(assemblies\.[^/]+\.blob|assembly-store)\.so)$' |
        while read -r m; do
            mkdir -p "$out/$name/$(dirname "$m")"
            unzip -p "$apk" "$m" >"$out/$name/$m"
        done
    python3 -I /w/dotnet/inputs.py "$t" "$rid" >"$out/$name.inputs.txt"
    echo "store $name: $(find "$out/$name" -type f | wc -l) store files, $(wc -l <"$out/$name.inputs.txt") assemblies"
}

stage_store() {
    out=/samples/store
    rm -rf "$out"
    mkdir -p "$out"
    build net8 8.0.428 net8.0-android android-arm64
    build net9 9.0.321 net9.0-android android-x86
    build net10 10.0.404 net10.0-android android-x64
    build net11 11.0.100 net11.0-android android-arm64 -p:UseMonoRuntime=false
}

stage_nuget() {
    out=/samples/nuget
    t=/tmp/build/nuget
    rm -rf "$out" "$t" "$NUGET_PACKAGES/dexscope.textkit"
    mkdir -p "$out" "$t/feed"
    cp -r /w/dotnet/textkit "$t/textkit"
    cp -r /w/dotnet/libapp "$t/libapp"
    printf '{"sdk":{"version":"8.0.428","rollForward":"disable"}}' >"$t/global.json"
    printf '%s\n' '<?xml version="1.0" encoding="utf-8"?>' '<configuration>' '  <packageSources>' \
        '    <clear />' "    <add key=\"local\" value=\"$t/feed\" />" '  </packageSources>' '</configuration>' \
        >"$t/NuGet.Config"
    (
        cd "$t"
        dotnet pack textkit/Dexscope.TextKit.csproj -c Release -o packed >pack.log 2>&1 || { tail -40 pack.log; exit 1; }
        python3 -I /w/dotnet/nupkg.py packed/Dexscope.TextKit.1.2.0.nupkg feed/Dexscope.TextKit.1.2.0.nupkg
        dotnet publish libapp/LibApp.csproj -c Release --configfile NuGet.Config -o pub >publish.log 2>&1 ||
            { tail -40 publish.log; exit 1; }
        # The image has no zip: the archive is written by Python, its entries
        # in name order with one fixed time, so a rebuild gives the same bytes.
        python3 -I -c '
import os, sys, zipfile
root, target = sys.argv[1], sys.argv[2]
names = sorted(os.path.relpath(os.path.join(d, f), root) for d, _, fs in os.walk(root) for f in fs)
with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
    for name in names:
        info = zipfile.ZipInfo(name, (2020, 1, 2, 3, 4, 6))
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o644 << 16
        with open(os.path.join(root, name), "rb") as f:
            archive.writestr(info, f.read())
' pub "$out/libapp.zip"
    ) || { echo "nuget: build failed"; exit 1; }
    cp "$t/feed/Dexscope.TextKit.1.2.0.nupkg" "$out/"
    unzip -Zv "$out/libapp.zip" >"$out/libapp.zip.unzip.txt"
    {
        printf 'package %s\n' "$(unzip -p "$out/Dexscope.TextKit.1.2.0.nupkg" lib/net8.0/Dexscope.TextKit.dll | sha256sum | cut -c1-64)"
        printf 'libapp  %s\n' "$(unzip -p "$out/libapp.zip" Dexscope.TextKit.dll | sha256sum | cut -c1-64)"
    } >"$out/identity.txt"
    echo "nuget: built"
}

# Outputs belong to the calling user, whatever the container ran as.
trap 'chown -R "${OWNER:-0:0}" /samples/store /samples/nuget 2>/dev/null || true' EXIT

for stage in ${*:-store nuget}; do
    "stage_$stage"
done
