//! The fixture registry: every file under `tests/samples/` with what it is.
//!
//! Two invariants:
//!
//! 1. Every file under `tests/samples/` (outside `build/`, the recipe) is
//!    registered, either as a fixture or as a tool listing of one, and every
//!    registered file exists.
//! 2. Every fact registered for a fixture equals what the crate reads. The
//!    facts are taken from the tool listings committed beside each fixture,
//!    which `tests/samples/build/build.sh` records in Docker.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items
)]

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

/// What a fixture is, which decides the listings it carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// An APK: `unzip -Zv`, `aapt2 dump badging` and `xmltree`, `apksigner verify`.
    Apk,
    /// A DEX file: `dexdump -f -h -d`.
    Dex,
    /// A 041 container: the file header of each entry (`dexdump -f`, filtered).
    DexContainer,
    /// A 041 container with code: the file header of each entry, and every
    /// method with code disassembled (`dexdump -d`, natives left out).
    DexContainerCode,
    /// A DEX file compared with another fixture rather than a listing.
    DexTwin,
    /// A ZIP archive: `unzip -Zv`.
    Zip,
    /// An APK built by `aapt2 link`: `unzip -Zv` and the manifest's
    /// `aapt2 dump xmltree`.
    LinkedApk,
    /// An APK of tampered documents, listed entry by entry.
    TamperApk,
    /// An APK with a resource table: `aapt2 dump resources` and
    /// `aapt2 dump badging`.
    TableApk,
    /// The `aapt2 dump xmltree` listing of one entry of an APK
    /// (`<apk>@<entry path, / as @>.xmltree.txt`), or aapt2's diagnostics
    /// for it (`.xmltree.err`).
    EntryListing,
    /// An APK signed by apksigner: `unzip -Zv` and `apksigner verify`.
    SignedApk,
    /// A v4 signature file beside its APK, compared by `tests/sign_listing.rs`.
    Idsig,
    /// An Android App Bundle: `bundletool dump manifest`, `dump config` and
    /// `dump resources --values`, `unzip -Z1`.
    Aab,
    /// An APK set: `unzip -Z1` and bundletool's extraction for two devices.
    ApkSet,
    /// An XAPK or APKM: the index fields written, `unzip -Z1`.
    IndexedBundle,
    /// An XAPK whose base APK has its v4 signature beside it: an
    /// [`Kind::IndexedBundle`]'s listings and apksigner's verification of
    /// the pair.
    SignedBundle,
    /// An APK shipping a baseline profile: an [`Kind::Apk`]'s listings and
    /// the data the profile was written from.
    ProfiledApk,
    /// A DEX file with native methods, compared with a library's symbols
    /// by `tests/jni_names.rs`.
    JniDex,
    /// A native library: its exported JNI symbols (`nm -D`).
    NativeLibrary,
    /// An APK whose libraries export some native methods by name and
    /// register the rest in `JNI_OnLoad`: an [`Kind::Apk`]'s listings and
    /// the registration table the build wrote, each record with its ABI and
    /// its code's address (`nm`), compared by `tests/jni_names.rs`.
    JniApk,
    /// A DEX file of Kotlin classes: their metadata as kotlin-metadata-jvm
    /// lists it.
    KotlinDex,
    /// An APK of layouts: `aapt2 dump resources`; each layout's listing is
    /// an [`Kind::EntryListing`].
    LayoutApk,
    /// A profile, metadata or `.dm` file written by androidx's
    /// ProfileTranscoder; their data is listed in `profile.txt`.
    Profile,
    /// The data the profiles were written from.
    ProfileListing,
    /// A .NET for Android assembly store file, extracted from the APK a
    /// .NET SDK built.
    AssemblyStore,
    /// What a .NET build recorded: the APK's members, the sha256 of each
    /// assembly it packed into its store, the SDK and workload.
    StoreListing,
    /// A library as it is published for others to bundle (a Maven JAR, AAR
    /// or POM, a NuGet package), or what its build recorded of it.
    LibraryArtifact,
    /// R8's mapping of every class and method it renamed, inlined or
    /// removed, from the original name to the one in its output.
    R8Mapping,
}

impl Kind {
    /// Returns the suffixes of the listings `build.sh` records for this kind.
    fn listings(self) -> &'static [&'static str] {
        match self {
            Kind::Apk => &[
                ".unzip.txt",
                ".badging.txt",
                ".xmltree.txt",
                ".apksigner.txt",
            ],
            Kind::Dex => &[".dexdump.txt"],
            Kind::DexContainer => &[".dexdump-f.txt"],
            Kind::DexContainerCode => &[".dexdump-f.txt", ".dexdump-code.txt"],
            Kind::Zip => &[".unzip.txt"],
            Kind::LinkedApk => &[".unzip.txt", ".xmltree.txt"],
            Kind::TableApk => &[".resources.txt", ".badging.txt"],
            Kind::SignedApk => &[".unzip.txt", ".apksigner.txt"],
            Kind::Aab => &[
                ".manifest.txt",
                ".config.txt",
                ".resources.txt",
                ".unzip.txt",
            ],
            Kind::ApkSet => &[".unzip.txt", ".extract-21.txt", ".extract-34.txt"],
            Kind::IndexedBundle => &[".fields.txt", ".unzip.txt"],
            Kind::SignedBundle => &[".fields.txt", ".unzip.txt", ".v4.txt"],
            Kind::ProfiledApk => &[
                ".unzip.txt",
                ".badging.txt",
                ".xmltree.txt",
                ".apksigner.txt",
                ".profile.txt",
            ],
            Kind::NativeLibrary => &[".nm.txt"],
            Kind::JniApk => &[
                ".unzip.txt",
                ".badging.txt",
                ".xmltree.txt",
                ".apksigner.txt",
                ".registered.txt",
            ],
            Kind::KotlinDex => &[".metadata.txt", ".dexdump.txt"],
            Kind::LayoutApk => &[".resources.txt"],
            Kind::Profile | Kind::ProfileListing => &[],
            Kind::AssemblyStore | Kind::StoreListing => &[],
            Kind::LibraryArtifact | Kind::R8Mapping => &[],
            Kind::JniDex => &[],
            Kind::DexTwin | Kind::TamperApk | Kind::EntryListing | Kind::Idsig => &[],
        }
    }
}

/// One fixture: its path under `tests/samples/` and its kind.
struct Fixture {
    path: &'static str,
    kind: Kind,
}

/// Every fixture. A file under `tests/samples/` that is neither listed here
/// nor a listing of an entry here fails [`every_sample_is_registered`].
const FIXTURES: &[Fixture] = &[
    // The hello fixture (stage `hello` of build.sh): one class, a binary
    // manifest, signed with JAR signing and schemes v2 and v3.
    Fixture {
        path: "hello/hello.apk",
        kind: Kind::Apk,
    },
    Fixture {
        path: "hello/classes.dex",
        kind: Kind::Dex,
    },
    // The DEX corpus (tests/samples/build/corpus/), stage `dex` of build.sh:
    // D8 and R8 of build-tools 37 at several minimum API levels.
    Fixture {
        path: "dex/d8-debug-api21.dex",
        kind: Kind::Dex,
    },
    Fixture {
        path: "dex/d8-api21.dex",
        kind: Kind::Dex,
    },
    Fixture {
        path: "dex/d8-api24.dex",
        kind: Kind::Dex,
    },
    Fixture {
        path: "dex/d8-api26.dex",
        kind: Kind::Dex,
    },
    Fixture {
        path: "dex/d8-api28.dex",
        kind: Kind::Dex,
    },
    Fixture {
        path: "dex/d8-api30.dex",
        kind: Kind::Dex,
    },
    Fixture {
        path: "dex/d8-api35.dex",
        kind: Kind::Dex,
    },
    Fixture {
        path: "dex/r8-api21.dex",
        kind: Kind::Dex,
    },
    Fixture {
        path: "dex/r8-api28.dex",
        kind: Kind::Dex,
    },
    // invokedynamic kept as invoke-custom (D8 --no-desugaring): call sites
    // and method handles.
    Fixture {
        path: "dex/d8-nodesugar-api26.dex",
        kind: Kind::Dex,
    },
    // Derived by dexpatch.py: version 040 (D8 caps at 039), hidden API data.
    Fixture {
        path: "dex/v040.dex",
        kind: Kind::Dex,
    },
    Fixture {
        path: "dex/hiddenapi.dex",
        kind: Kind::Dex,
    },
    // The 041 container (stage `container`): two entries, and the same input
    // built as separate files (tests/container.rs compares them); and the
    // program with code calling across its two entries.
    Fixture {
        path: "container/container.dex",
        kind: Kind::DexContainer,
    },
    Fixture {
        path: "container/calls.dex",
        kind: Kind::DexContainerCode,
    },
    Fixture {
        path: "container/split1.dex",
        kind: Kind::DexTwin,
    },
    Fixture {
        path: "container/split2.dex",
        kind: Kind::DexTwin,
    },
    // ZIP archives from Python's zipfile and Info-ZIP (stage `zip`).
    Fixture {
        path: "zip/plain.zip",
        kind: Kind::Zip,
    },
    Fixture {
        path: "zip/comment.zip",
        kind: Kind::Zip,
    },
    Fixture {
        path: "zip/stream.zip",
        kind: Kind::Zip,
    },
    Fixture {
        path: "zip/zip64.zip",
        kind: Kind::Zip,
    },
    Fixture {
        path: "zip/zip64local.zip",
        kind: Kind::Zip,
    },
    // .NET assembly stores (`run.sh dotnet`): the app built by the .NET 8,
    // 9, 10 and 11 SDKs, one ABI each.
    Fixture {
        path: "store/net8/assemblies/assemblies.blob",
        kind: Kind::AssemblyStore,
    },
    Fixture {
        path: "store/net8/assemblies/assemblies.arm64_v8a.blob",
        kind: Kind::AssemblyStore,
    },
    Fixture {
        path: "store/net8/assemblies/assemblies.manifest",
        kind: Kind::AssemblyStore,
    },
    Fixture {
        path: "store/net9/lib/x86/libassemblies.x86.blob.so",
        kind: Kind::AssemblyStore,
    },
    Fixture {
        path: "store/net10/lib/x86_64/libassembly-store.so",
        kind: Kind::AssemblyStore,
    },
    Fixture {
        path: "store/net11/lib/arm64-v8a/libassembly-store.so",
        kind: Kind::AssemblyStore,
    },
    Fixture {
        path: "store/net8.inputs.txt",
        kind: Kind::StoreListing,
    },
    Fixture {
        path: "store/net8.members.txt",
        kind: Kind::StoreListing,
    },
    Fixture {
        path: "store/net8.workloads.txt",
        kind: Kind::StoreListing,
    },
    Fixture {
        path: "store/net9.inputs.txt",
        kind: Kind::StoreListing,
    },
    Fixture {
        path: "store/net9.members.txt",
        kind: Kind::StoreListing,
    },
    Fixture {
        path: "store/net9.workloads.txt",
        kind: Kind::StoreListing,
    },
    Fixture {
        path: "store/net10.inputs.txt",
        kind: Kind::StoreListing,
    },
    Fixture {
        path: "store/net10.members.txt",
        kind: Kind::StoreListing,
    },
    Fixture {
        path: "store/net10.workloads.txt",
        kind: Kind::StoreListing,
    },
    Fixture {
        path: "store/net11.inputs.txt",
        kind: Kind::StoreListing,
    },
    Fixture {
        path: "store/net11.members.txt",
        kind: Kind::StoreListing,
    },
    Fixture {
        path: "store/net11.workloads.txt",
        kind: Kind::StoreListing,
    },
    // ART profiles (stage `profile`): one profile's data in each format.
    Fixture {
        path: "profile/baseline.prof",
        kind: Kind::Profile,
    },
    Fixture {
        path: "profile/baseline.profm",
        kind: Kind::Profile,
    },
    Fixture {
        path: "profile/primary.prof",
        kind: Kind::Profile,
    },
    Fixture {
        path: "profile/app.dm",
        kind: Kind::Profile,
    },
    Fixture {
        path: "profile/profile.txt",
        kind: Kind::ProfileListing,
    },
    // Layouts (stage `layout`): three layouts, a landscape and a density
    // variant, and the table they reference.
    Fixture {
        path: "layout/layout.apk",
        kind: Kind::LayoutApk,
    },
    Fixture {
        path: "layout/layout.apk@res@layout@form.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "layout/layout.apk@res@layout@main.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "layout/layout.apk@res@layout-land@main.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "layout/layout.apk@res@layout@row.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "layout/layout.apk@res@layout-xhdpi-v4@row.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    // Kotlin metadata (stage `kotlin`): one app dexed by D8 and by R8.
    Fixture {
        path: "kotlin/d8.dex",
        kind: Kind::KotlinDex,
    },
    Fixture {
        path: "kotlin/r8.dex",
        kind: Kind::KotlinDex,
    },
    // JNI names (stage `jni`): native methods dexed by D8, and a library
    // exporting the names javac -h gave them.
    Fixture {
        path: "jni/classes.dex",
        kind: Kind::JniDex,
    },
    Fixture {
        path: "jni/libnative.so",
        kind: Kind::NativeLibrary,
    },
    // The same methods and a class whose methods `JNI_OnLoad` registers,
    // packaged with the library built for two ABIs.
    Fixture {
        path: "jni/jni.apk",
        kind: Kind::JniApk,
    },
    Fixture {
        path: "jni/jni.apk@classes.dex.dexdump.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "jni/jni.apk@lib@arm64-v8a@libnative.so.nm.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "jni/jni.apk@lib@armeabi-v7a@libnative.so.nm.txt",
        kind: Kind::EntryListing,
    },
    // Bundles (stage `bundle`): an AAB and its APK set built by bundletool,
    // and the APKs extracted for one device packed as an XAPK and an APKM.
    Fixture {
        path: "bundle/app.aab",
        kind: Kind::Aab,
    },
    Fixture {
        path: "bundle/app.apks",
        kind: Kind::ApkSet,
    },
    Fixture {
        path: "bundle/app.apkm",
        kind: Kind::IndexedBundle,
    },
    Fixture {
        path: "bundle/app.xapk",
        kind: Kind::SignedBundle,
    },
    // Signatures (stage `sign`): the hello archive signed by apksigner in
    // each scheme, with a v4 signature file beside one.
    Fixture {
        path: "sign/ec.apk",
        kind: Kind::SignedApk,
    },
    Fixture {
        path: "sign/multi.apk",
        kind: Kind::SignedApk,
    },
    Fixture {
        path: "sign/rotated.apk",
        kind: Kind::SignedApk,
    },
    Fixture {
        path: "sign/stamp.apk",
        kind: Kind::SignedApk,
    },
    Fixture {
        path: "sign/v1.apk",
        kind: Kind::SignedApk,
    },
    Fixture {
        path: "sign/v2.apk",
        kind: Kind::SignedApk,
    },
    Fixture {
        path: "sign/v3.apk",
        kind: Kind::SignedApk,
    },
    Fixture {
        path: "sign/v4.apk",
        kind: Kind::SignedApk,
    },
    Fixture {
        path: "sign/verity.apk",
        kind: Kind::SignedApk,
    },
    Fixture {
        path: "sign/v4.apk.idsig",
        kind: Kind::Idsig,
    },
    // The manifest (stage `manifest`): every element the package layer
    // reads, components split over two DEX files, a native library.
    Fixture {
        path: "manifest/manifest.apk",
        kind: Kind::Apk,
    },
    Fixture {
        path: "manifest/classes.dex",
        kind: Kind::Dex,
    },
    Fixture {
        path: "manifest/classes2.dex",
        kind: Kind::Dex,
    },
    // The app (stage `app`): framework calls a model states and a class
    // hierarchy over two DEX files and a baseline profile of them, with the
    // program dexed whole in debug mode and by R8.
    // The textkit library of ours and an application bundling it (stage
    // `library` of build.sh): the library as a Maven JAR with its POM, an
    // AAR with the POM beside it, the three as a Maven repository lays them
    // out, and dexed alone; the application dexed
    // with it by D8 and by R8, with R8's mapping, and packaged.
    Fixture {
        path: "library/textkit-1.2.0.jar",
        kind: Kind::LibraryArtifact,
    },
    Fixture {
        path: "library/textkit-1.2.0.aar",
        kind: Kind::LibraryArtifact,
    },
    Fixture {
        path: "library/textkit-1.2.0.pom",
        kind: Kind::LibraryArtifact,
    },
    Fixture {
        path: "library/textkit-repo.zip",
        kind: Kind::LibraryArtifact,
    },
    Fixture {
        path: "library/textkit.dex",
        kind: Kind::Dex,
    },
    Fixture {
        path: "library/libapp-d8.dex",
        kind: Kind::Dex,
    },
    Fixture {
        path: "library/libapp-r8.dex",
        kind: Kind::Dex,
    },
    Fixture {
        path: "library/libapp-r8.mapping.txt",
        kind: Kind::R8Mapping,
    },
    Fixture {
        path: "library/libapp.apk",
        kind: Kind::Apk,
    },
    // The Dexscope.TextKit package of ours and an application bundling it
    // (stage `nuget` of dotnet/build.sh): the package, the application
    // published, and the sha256 of the package's assembly in each.
    Fixture {
        path: "nuget/Dexscope.TextKit.1.2.0.nupkg",
        kind: Kind::LibraryArtifact,
    },
    Fixture {
        path: "nuget/libapp.zip",
        kind: Kind::Zip,
    },
    Fixture {
        path: "nuget/identity.txt",
        kind: Kind::LibraryArtifact,
    },
    Fixture {
        path: "app/app.apk",
        kind: Kind::ProfiledApk,
    },
    Fixture {
        path: "app/classes.dex",
        kind: Kind::Dex,
    },
    Fixture {
        path: "app/classes2.dex",
        kind: Kind::Dex,
    },
    Fixture {
        path: "app/debug.dex",
        kind: Kind::Dex,
    },
    Fixture {
        path: "app/r8.dex",
        kind: Kind::Dex,
    },
    // Resource tables (stage `arsc`): one app linked by aapt2 four ways.
    Fixture {
        path: "arsc/arsc.apk",
        kind: Kind::TableApk,
    },
    Fixture {
        path: "arsc/compact.apk",
        kind: Kind::TableApk,
    },
    Fixture {
        path: "arsc/shared.apk",
        kind: Kind::TableApk,
    },
    Fixture {
        path: "arsc/sparse.apk",
        kind: Kind::TableApk,
    },
    // The launcher icon (stage `icon`): an adaptive icon from Android 8,
    // a raster before it.
    Fixture {
        path: "icon/icon.apk",
        kind: Kind::TableApk,
    },
    // Binary XML (stage `axml`): an app linked by aapt2, and tampered
    // copies of its documents (axmltamper.py), each with its listing.
    Fixture {
        path: "axml/axml.apk",
        kind: Kind::LinkedApk,
    },
    Fixture {
        path: "axml/tamper.apk",
        kind: Kind::TamperApk,
    },
    Fixture {
        path: "axml/axml.apk@res@anim@turn.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/axml.apk@res@drawable@shape.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/axml.apk@res@layout@main.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/axml.apk@res@layout@part.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/axml.apk@res@xml@text.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@attr-size-16.xml.xmltree.err",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@attr-size-16.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@attr-size-24.xml.xmltree.err",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@attr-size-24.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@attr-start-24.xml.xmltree.err",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@attr-start-24.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@bad-node.xml.xmltree.err",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@bad-node.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@blank-name.xml.xmltree.err",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@blank-name.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@name-past-pool.xml.xmltree.err",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@name-past-pool.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@no-pool.xml.xmltree.err",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@no-pool.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@outer-type.xml.xmltree.err",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@outer-type.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@oversize.xml.xmltree.err",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@oversize.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@pool-unterminated.xml.xmltree.err",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@pool-unterminated.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@repeated-pool.xml.xmltree.err",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@repeated-pool.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@trailing.xml.xmltree.err",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@trailing.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@unknown-node.xml.xmltree.err",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@unknown-node.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@unknown-prelude.xml.xmltree.err",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@unknown-prelude.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@utf8-length.xml.xmltree.err",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@utf8-length.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@values.xml.xmltree.err",
        kind: Kind::EntryListing,
    },
    Fixture {
        path: "axml/tamper.apk@tamper@values.xml.xmltree.txt",
        kind: Kind::EntryListing,
    },
];

/// Returns the directory of the samples.
fn samples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/samples")
}

/// Collects every file below `dir`, relative to `root`, skipping `build/`.
fn walk(root: &Path, dir: &Path, out: &mut BTreeSet<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let rel = path
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel == "build" {
            continue;
        }
        if path.is_dir() {
            walk(root, &path, out);
        } else {
            out.insert(rel);
        }
    }
}

#[test]
fn every_sample_is_registered() {
    let root = samples();
    let mut found = BTreeSet::new();
    walk(&root, &root, &mut found);
    let mut registered = BTreeSet::new();
    for f in FIXTURES {
        registered.insert(f.path.to_string());
        for suffix in f.kind.listings() {
            registered.insert(format!("{}{suffix}", f.path));
        }
    }
    let unregistered: Vec<_> = found.difference(&registered).collect();
    let missing: Vec<_> = registered.difference(&found).collect();
    assert!(
        unregistered.is_empty(),
        "files under tests/samples/ not registered: {unregistered:?}"
    );
    assert!(missing.is_empty(), "registered files missing: {missing:?}");
}
