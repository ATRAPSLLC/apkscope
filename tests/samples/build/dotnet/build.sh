#!/bin/sh
# Builds the assembly store fixtures under tests/samples/store/: the app in
# app/ published in Release with each .NET SDK for one ABI, its store files
# extracted from the APK. Runs inside the image of the Dockerfile beside this
# script, started by `../run.sh dotnet`: /w is tests/samples/build
# (read-only), /samples is tests/samples/.
#
#   sh /w/dotnet/build.sh
#
# For each build <name>, /samples/store/ receives:
#   <name>/<path in the APK>   every store file of the APK
#   <name>.members.txt         the APK's member names
#   <name>.inputs.txt          per assembly the store holds: its name and the
#                              sha256 of the file the build packed into the
#                              store, before compression
#   <name>.workloads.txt       the SDK and its Android workload
set -eu
export DOTNET_CLI_HOME=/tmp/home NUGET_PACKAGES=/tmp/nuget DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=1
mkdir -p "$DOTNET_CLI_HOME" "$NUGET_PACKAGES"
out=/samples/store
rm -rf "$out"
mkdir -p "$out"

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

# Outputs belong to the calling user, whatever the container ran as.
trap 'chown -R "${OWNER:-0:0}" "$out"' EXIT

build net8 8.0.428 net8.0-android android-arm64
build net9 9.0.321 net9.0-android android-x86
build net10 10.0.404 net10.0-android android-x64
build net11 11.0.100 net11.0-android android-arm64 -p:UseMonoRuntime=false
