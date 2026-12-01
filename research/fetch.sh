#!/bin/sh
# Fetches the reference sources the parsers are written against, pinned to the
# commits named below. Run from this directory: sh fetch.sh.
# Nothing here is committed.
#
# Each repository is fetched shallowly (one commit, blobs on demand) into a
# bare store under .store/, and only the paths named are written out (their
# blobs read one by one) into a plain directory, which records its commit in
# .pinned.
# No working tree is checked out, so nothing here changes a git index; a
# directory whose .pinned matches is left alone.
set -eu
A=https://android.googlesource.com/platform
H=https://github.com

get() { # dir url commit path...
    d=$1; u=$2; c=$3; shift 3
    if [ -f "$d/.pinned" ] && [ "$(cat "$d/.pinned")" = "$c" ]; then
        return 0
    fi
    s=".store/$(echo "$d" | tr / _).git"
    if [ ! -d "$s" ]; then
        git init -q --bare "$s"
        git -C "$s" config core.repositoryformatversion 1
        git -C "$s" config extensions.partialClone origin
        git -C "$s" config remote.origin.url "$u"
        git -C "$s" config remote.origin.promisor true
        git -C "$s" config remote.origin.partialclonefilter blob:none
    fi
    git -C "$s" fetch -q --depth 1 --filter=blob:none origin "$c"
    rm -rf "$d"
    mkdir -p "$d"
    # ls-tree lists only the paths asked for, so only their blobs are fetched
    # (git archive reads every blob of the tree and pulls the whole repository).
    # The listing goes through a file so a failing ls-tree stops the script.
    git -C "$s" ls-tree -r FETCH_HEAD -- "$@" >"$d/.tree"
    [ -s "$d/.tree" ] || { echo "fetch.sh: nothing matched in $d" >&2; exit 1; }
    while read -r mode type oid path; do
        [ "$type" = blob ] || continue
        mkdir -p "$d/$(dirname "$path")"
        git -C "$s" cat-file blob "$oid" >"$d/$path"
    done <"$d/.tree"
    rm "$d/.tree"
    echo "$c" >"$d/.pinned"
}

# DEX: structures, verifier, instruction table, hidden API, profiles, dexdump
# (android17-release).
get aosp/art "$A/art" b753cf97923c3695338d21466fa14c57b480a59a \
    libdexfile libprofile runtime/hidden_api.h runtime/art_method.cc runtime/jni/java_vm_ext.cc \
    libartbase/base/hiddenapi_flags.h libartbase/base/leb128.h dexdump \
    libartbase/base/zip_archive.cc libartbase/base/zip_archive.h
# DEX: constraint tables (current) and the original format documents (2010).
get aosp/dalvik "$A/dalvik" 838bd34deecb3715b2b4006edede2ab79e42e336 docs
get aosp/dalvik-gingerbread "$A/dalvik" android-2.3_r1 docs
# ZIP as the platform reads it (android17-release).
# ZIP as the platform reads it (android16-release).
get aosp/libziparchive "$A/system/libziparchive" 8c51527debf9394dfa515f7e6c7941d2720c6d01 .
# Signature schemes v1 to v4, source stamp.
get aosp/apksig "$A/tools/apksig" 184702d9d18877edf9e5296c4e191cf0aa2b5fbb src/main
# Binary XML and resource tables, attribute ids, aapt2 protobuf, platform APK
# parsing (android17-release).
get aosp/frameworks-base "$A/frameworks/base" 94b4c163b7dfe5ce3607f7bb8456f9573f7de57d \
    libs/androidfw/include/androidfw/ResourceTypes.h libs/androidfw/ResourceTypes.cpp \
    libs/androidfw/include/androidfw/ApkParsing.h \
    core/res/res/values/public-final.xml core/res/res/values/public-staging.xml \
    core/res/res/values/attrs_manifest.xml \
    core/java/android/os/Build.java \
    core/java/android/util/TypedValue.java core/jni/android_util_XmlBlock.cpp \
    core/java/com/android/internal/pm/pkg/component core/java/com/android/internal/pm/pkg/parsing \
    core/java/android/content/res/TypedArray.java core/java/android/content/res/XmlBlock.java \
    core/java/com/android/internal/pm/parsing/pkg/PackageImpl.java \
    core/java/android/os/FileUtils.java core/java/android/content/pm/ActivityInfo.java \
    libs/androidfw/include/androidfw/ApkAssets.h libs/androidfw/include/androidfw/Asset.h \
    libs/androidfw/include/androidfw/AssetManager2.h \
    core/java/android/os/incremental/V4Signature.java \
    core/java/android/view/LayoutInflater.java core/java/com/android/internal/policy/PhoneLayoutInflater.java \
    libs/androidfw/ResourceUtils.cpp core/jni/android_util_AssetManager.cpp \
    core/java/android/content/pm/parsing/FrameworkParsingPackageUtils.java \
    tools/aapt2/Resources.proto tools/aapt2/Configuration.proto \
    tools/aapt2/ResourcesInternal.proto tools/aapt2/ApkInfo.proto \
    core/java/android/util/apk core/java/android/content/pm/parsing \
    libs/androidfw/AssetsProvider.cpp libs/androidfw/Asset.cpp libs/androidfw/ZipFileRO.cpp \
    libs/androidfw/ApkAssets.cpp libs/androidfw/include/androidfw/ZipFileRO.h \
    tools/aapt2/Debug.cpp tools/aapt2/ResourceValues.cpp tools/aapt2/xml/XmlDom.cpp \
    tools/aapt2/format/binary/XmlFlattener.cpp tools/aapt2/ResourceUtils.cpp \
    tools/aapt2/ResourceValues.h tools/aapt2/Resource.h tools/aapt2/cmd/Dump.cpp tools/aapt2/text/Printer.cpp \
    tools/aapt2/LoadedApk.cpp tools/aapt2/xml/XmlDom.h \
    tools/aapt2/format/binary/BinaryResourceParser.cpp tools/aapt2/format/binary/ResEntryWriter.cpp \
    tools/aapt2/format/binary/TableFlattener.cpp tools/aapt2/ResourceTable.cpp tools/aapt2/Resource.cpp \
    libs/androidfw/LoadedArsc.cpp libs/androidfw/include/androidfw/LoadedArsc.h \
    libs/androidfw/ConfigDescription.cpp libs/androidfw/include/androidfw/ConfigDescription.h \
    libs/androidfw/AssetManager2.cpp libs/androidfw/include/androidfw/ResourceUtils.h \
    libs/androidfw/TypeWrappers.cpp libs/androidfw/include/androidfw/TypeWrappers.h \
    libs/androidfw/Locale.cpp libs/androidfw/LocaleData.cpp tools/aapt2/dump/DumpManifest.cpp \
    libs/androidfw/ChunkIterator.cpp libs/androidfw/include/androidfw/Chunk.h \
    libs/androidfw/include/androidfw/Util.h libs/androidfw/Util.cpp \
    libs/androidfw/LocaleDataLookup.cpp libs/androidfw/include/androidfw/LocaleDataLookup.h \
    libs/androidfw/include/androidfw/LocaleData.h libs/androidfw/tests/ConfigLocale_test.cpp \
    libs/androidfw/AttributeResolution.cpp libs/androidfw/include/androidfw/AttributeFinder.h \
    libs/androidfw/include/androidfw/AttributeResolution.h \
    libs/androidfw/include/androidfw/Locale.h
# Kotlin metadata, .NET for Android assembly stores, bundle index, baseline profiles.
get ref/kotlin "$H/JetBrains/kotlin" d000387405ba9d056bb447ae5670ab124dd85c63 \
    core/metadata/src core/metadata.jvm/src
# The `kotlin.Metadata` annotation itself: its elements and their defaults.
get ref/kotlin-stdlib "$H/JetBrains/kotlin" d000387405ba9d056bb447ae5670ab124dd85c63 \
    libraries/stdlib/jvm/runtime/kotlin/Metadata.kt \
    libraries/kotlinx-metadata/jvm/src/kotlin/metadata/jvm/KotlinClassMetadata.kt \
    libraries/kotlinx-metadata/jvm/src/kotlin/metadata/jvm/internal/JvmReadUtils.kt
get ref/dotnet-android "$H/dotnet/android" 6d7282f8452c23fe6fb9a54b13a505239056a077 \
    Documentation/project-docs tests/Utilities/AssemblyStore \
    src/Microsoft.Android.Build.Tasks/Utilities/AssemblyStoreAssemblyInfo.cs \
    src/Microsoft.Android.Build.Tasks/Utilities/AssemblyStoreBuilder.cs \
    src/Microsoft.Android.Build.Tasks/Utilities/AssemblyStoreElfWriter.cs \
    src/Microsoft.Android.Build.Tasks/Utilities/AssemblyStoreGenerator.Classes.cs \
    src/Microsoft.Android.Build.Tasks/Utilities/AssemblyStoreGenerator.cs \
    src/Microsoft.Android.Build.Tasks/Utilities/AssemblyCompression.cs \
    src/native/clr/host/assembly-store.cc src/native/clr/include/host/assembly-store.hh \
    src/native/clr/include/xamarin-app.hh
# ELF structures and constants, for the ELF-wrapped assembly stores
# (android17-release).
get aosp/bionic "$A/bionic" 06356e41c5ed7b12220b24c05ba4fdb873b126a7 \
    libc/kernel/uapi/linux/elf.h libc/include/elf.h
# The released store writers and the Mono runtime's readers: .NET 8
# (34.0.154, the assemblies.blob set), 9 (35.0.105), 10 (36.1.118) and 11
# (37.2.31).
get ref/dotnet-android-8 "$H/dotnet/android" 82d8938cf80f6d5fa6c28529ddfbdb753d805ab4 \
    Documentation/project-docs/AssemblyStores.md \
    src/Xamarin.Android.Build.Tasks/Utilities/ArchAssemblyStore.cs src/Xamarin.Android.Build.Tasks/Utilities/AssemblyCompression.cs \
    src/Xamarin.Android.Build.Tasks/Utilities/AssemblyStore.cs src/Xamarin.Android.Build.Tasks/Utilities/AssemblyStoreAssemblyInfo.cs \
    src/Xamarin.Android.Build.Tasks/Utilities/AssemblyStoreGenerator.cs src/Xamarin.Android.Build.Tasks/Utilities/AssemblyStoreGlobalIndex.cs \
    src/Xamarin.Android.Build.Tasks/Utilities/AssemblyStoreIndexEntry.cs src/Xamarin.Android.Build.Tasks/Utilities/CommonAssemblyStore.cs \
    src/monodroid/jni/embedded-assemblies-zip.cc src/monodroid/jni/embedded-assemblies.cc \
    src/monodroid/jni/embedded-assemblies.hh src/monodroid/jni/xamarin-app.hh
get ref/dotnet-android-9 "$H/dotnet/android" 1dcfb6f8779c33b6f768c996495cb90ecd729329 \
    Documentation/project-docs/AssemblyStores.md \
    src/Xamarin.Android.Build.Tasks/Utilities/AssemblyCompression.cs src/Xamarin.Android.Build.Tasks/Utilities/AssemblyStoreAssemblyInfo.cs \
    src/Xamarin.Android.Build.Tasks/Utilities/AssemblyStoreBuilder.cs src/Xamarin.Android.Build.Tasks/Utilities/AssemblyStoreGenerator.Classes.cs \
    src/Xamarin.Android.Build.Tasks/Utilities/AssemblyStoreGenerator.cs \
    src/native/monodroid/embedded-assemblies-zip.cc src/native/monodroid/embedded-assemblies.cc \
    src/native/monodroid/embedded-assemblies.hh src/native/xamarin-app-stub/xamarin-app.hh
get ref/dotnet-android-10 "$H/dotnet/android" db080b91dbe7947a69005a203ea98d9bb207ad04 \
    Documentation/project-docs/AssemblyStores.md \
    src/Xamarin.Android.Build.Tasks/Utilities/AssemblyCompression.cs src/Xamarin.Android.Build.Tasks/Utilities/AssemblyStoreAssemblyInfo.cs \
    src/Xamarin.Android.Build.Tasks/Utilities/AssemblyStoreBuilder.cs src/Xamarin.Android.Build.Tasks/Utilities/AssemblyStoreGenerator.Classes.cs \
    src/Xamarin.Android.Build.Tasks/Utilities/AssemblyStoreGenerator.cs src/native/clr/include/xamarin-app.hh \
    src/native/mono/monodroid/embedded-assemblies-zip.cc src/native/mono/monodroid/embedded-assemblies.cc \
    src/native/mono/monodroid/embedded-assemblies.hh src/native/mono/xamarin-app-stub/xamarin-app.hh
get ref/dotnet-android-11 "$H/dotnet/android" c6663f24d64147d204525b3ba0c2762c6176bfc9 \
    Documentation/project-docs/AssemblyStores.md \
    src/Xamarin.Android.Build.Tasks/Utilities/AssemblyCompression.cs src/Xamarin.Android.Build.Tasks/Utilities/AssemblyStoreAssemblyInfo.cs \
    src/Xamarin.Android.Build.Tasks/Utilities/AssemblyStoreBuilder.cs src/Xamarin.Android.Build.Tasks/Utilities/AssemblyStoreGenerator.Classes.cs \
    src/Xamarin.Android.Build.Tasks/Utilities/AssemblyStoreGenerator.cs src/Xamarin.Android.Build.Tasks/Utilities/DlopenAssemblyStoreGenerator.cs \
    src/native/clr/include/xamarin-app.hh \
    src/native/mono/monodroid/embedded-assemblies-zip.cc src/native/mono/monodroid/embedded-assemblies.cc \
    src/native/mono/monodroid/embedded-assemblies.hh src/native/mono/xamarin-app-stub/xamarin-app.hh
get ref/bundletool "$H/google/bundletool" 586a43a450712a1067f3d92cf7574dee68226302 src/main/proto
# The Protocol Buffers wire format: wire types, tags and varints (v29.3).
get ref/protobuf "$H/protocolbuffers/protobuf" 85425fce61be6ce0d7ac6f2a154fef7de2e684f3 \
    src/google/protobuf/wire_format_lite.h src/google/protobuf/io/coded_stream.h \
    src/google/protobuf/io/coded_stream.cc java/core/src/main/java/com/google/protobuf/CodedInputStream.java
get ref/androidx "$H/androidx/androidx" 12d57d44489da54d312134b268d81e2293a4cd5f \
    profileinstaller/profileinstaller/src/main/java/androidx/profileinstaller
# ZIP as each release reads it, for the per-release rules: system/core
# held libziparchive up to Android 11, its own repository from Android 12.
for r in 5.0.0_r1 6.0.0_r1 7.0.0_r1 8.0.0_r1 9.0.0_r1 10.0.0_r1 11.0.0_r1; do
    get "aosp/ziparchive/android-$r" "$A/system/core" "android-$r" libziparchive include/ziparchive
done
for r in 12.0.0_r1 13.0.0_r1 14.0.0_r1 15.0.0_r1 16.0.0_r1; do
    get "aosp/ziparchive/android-$r" "$A/system/libziparchive" "android-$r" .
done
# How resources and the manifest are read by method, per release (libandroidfw).
for r in 5.0.0_r1 6.0.0_r1 7.0.0_r1 8.0.0_r1 9.0.0_r1 10.0.0_r1 11.0.0_r1 12.0.0_r1 13.0.0_r1 14.0.0_r1 15.0.0_r1 16.0.0_r1; do
    get "aosp/androidfw/android-$r" "$A/frameworks/base" "android-$r" \
        libs/androidfw/AssetManager.cpp libs/androidfw/ApkAssets.cpp libs/androidfw/AssetsProvider.cpp \
        libs/androidfw/ZipFileRO.cpp libs/androidfw/ResourceTypes.cpp libs/androidfw/LoadedArsc.cpp \
        libs/androidfw/ChunkIterator.cpp libs/androidfw/include/androidfw/Chunk.h \
        include/androidfw/ResourceTypes.h libs/androidfw/include/androidfw/ResourceTypes.h \
        core/jni/android_util_XmlBlock.cpp
done
# How the package parser reads the manifest, per release. The parser moved
# between these paths over the releases; each tag holds some of them.
for r in 5.0.0_r1 6.0.0_r1 7.0.0_r1 8.0.0_r1 9.0.0_r1 10.0.0_r1 11.0.0_r1 12.0.0_r1 13.0.0_r1 14.0.0_r1 15.0.0_r1 16.0.0_r1; do
    get "aosp/pm/android-$r" "$A/frameworks/base" "android-$r" \
        core/java/android/content/pm/PackageParser.java core/java/android/content/pm/parsing \
        services/core/java/com/android/server/pm/pkg/parsing \
        services/core/java/com/android/server/pm/parsing/pkg/PackageImpl.java \
        core/java/com/android/internal/pm/pkg/parsing core/java/com/android/internal/pm/pkg/component \
        core/java/com/android/internal/pm/parsing/pkg/PackageImpl.java \
        services/core/java/com/android/server/pm/pkg/component \
        core/java/android/content/res/TypedArray.java core/java/android/content/res/XmlBlock.java \
        core/java/android/os/FileUtils.java core/java/android/content/pm/ActivityInfo.java \
        core/java/android/util/apk core/java/android/util/jar
done
# UTF-8 to UTF-16 conversion used by the string pool (android17-release).
get aosp/libutils "$A/system/core" 545d2487e38192a2ce25040897ced877cf6b4f53 \
    libutils/binder/Unicode.cpp libutils/binder/include/utils/Unicode.h
# ZIP as the platform reads it, at android17-release, beside the android16 pin.
get aosp/ziparchive/android17-release "$A/system/libziparchive" bdd41f9c99400f241363b035eb64ad3d5f063c82 .
# Configuration constants (ACONFIGURATION_*) of ResTable_config (android17-release).
get aosp/native "$A/frameworks/native" ae266dcb706d083868578cfedce381ef44488a07 \
    include/android/configuration.h
# XmlUtils (value coercion of typed attributes) (android17-release).
get aosp/modules-utils "$A/frameworks/libs/modules-utils" a11fa5c814cc3239217ce4d093bfc5c808f73785 \
    java/com/android/internal/util/XmlUtils.java
