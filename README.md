# apkscope

Zero-copy readers for Android formats.

`apkscope` reads, with no SDK and no external tool:

- **ZIP** archives as Android reads them: the central directory, ZIP64, data
  descriptors and inflate, and for each Android release from 5 to 17 what the
  platform refuses (duplicate names, prefixed archives, local headers that
  disagree) and how it reads an entry of an unknown compression method,
  with the entry's bytes as that release reads them (`Zip::read_as`).
- **DEX** files, versions 035 to 041 and the 041 container: header, map, id
  tables, classes and members, code items, try blocks, debug info,
  annotations, encoded values, call sites, method handles and hidden API
  flags, with an audit against ART's verifier rules.
- **Dalvik** bytecode: every instruction format, payloads, the control flow
  facts (successors, throw edges), re-encoding, and `dexdump`-format text.
- **APK** packages: the manifest, the resource table entry, the DEX files in
  the order ART loads them, and the native libraries.
- **Binary XML** (`AndroidManifest.xml`, compiled layouts): string pools in
  UTF-8 and UTF-16, the node walk as Android performs it, for each Android
  release from 5 to 17 what the platform refuses, and the document as
  `aapt2 dump xmltree` prints it or as XML.
- **Resource tables** (`resources.arsc`): packages, type specs, types in every
  configuration (plain, sparse and 16-bit offsets), simple, compact and map
  entries, shared libraries, overlayables and staged aliases; for each
  Android release from 5 to 17 what the platform refuses to load; the
  configurations' qualifiers, matching and best match with the platform's
  locale data, and the value the platform chooses for a device.
- **Manifests**: `AndroidManifest.xml` as the platform's lite and full
  package parsers read it (attributes by resource id in the styleables'
  order, or by name), values as `TypedArray` and `XmlBlock` convert them,
  SDK levels, components with class names, intent filters and export, the
  framework's public attribute names, and for each Android release from 5
  to 17 what the package parser refuses.
- **Signatures**: the APK Signing Block found as the platform finds it,
  APK Signature Schemes v2, v3, v3.1 and v3.2 (signers, digests,
  certificates, attributes, rotation lineages), the source stamp, v4
  `.idsig` files and JAR signing (manifest, signature files, entry
  digests); content digests computed as the platform computes them
  (chunked SHA-256 and SHA-512, the verity tree, fs-verity). Public-key
  signatures are not verified; the signed bytes, algorithm, signature and
  key or certificate are handed out.
- **Bundles**: APK sets (`.apks`, the `toc.pb` index's variants, modules
  and APKs), APKM and XAPK archives (member APKs, expansion files and the
  index fields), Android App Bundles (modules, manifest, resource table
  and DEX entries); the protobuf wire format they use.
- **Kotlin metadata**: the kind, version and package of `kotlin.Metadata`,
  its payload decoded (both encodings), and the class, function and
  property names it declares.
- **JNI names**: the short and long symbol names of native methods, as the
  runtime looks them up.
- **Layouts**: the view tree of compiled layouts (class names as the
  inflater reads them, `<include>`, `<merge>`, styles), ids, sizes and
  other attributes with references resolved per configuration, and
  resource names as `Resources.getResourceName` gives them.
- **Protobuf resources**: aapt2's protobuf XML (elements, attributes with
  their resource ids and compiled values) and resource table (packages,
  types, entries, values per configuration), as in Android App Bundles.
- **.NET assembly stores**: the assembly stores of .NET for Android apps
  (.NET 8 to 11: the `assemblies.blob` set with its manifest, and the
  per-ABI store in an ELF library found by its `payload` section or
  `_assembly_store` symbol), their index, descriptors and names, and each
  assembly's image, decompressed from LZ4 or Zstandard.
- **ART profiles**: baseline profiles (010) and metadata (`.profm`), device
  profiles (015, 016) and `.dm` files: per dex file its key, checksum,
  classes, hot methods and method flags.

Every structure is a view that borrows the input and exposes its offset, its
declared size and its actual size. Where a declared value disagrees with the
bytes, the reader records a note and continues as Android does. One
unreadable item never loses the file. Work and memory that can grow beyond the
input are bounded by limits the caller sets.

## Unpacking a package

`examples/unpack` writes everything the crate reads from a file into a
folder, as `apktool d` does: a report with every note and every item that
could not be read, the archive's entries as Android reads them, the manifest
and every binary XML document as XML, the resource table, one listing per
class with its members and disassembly, the signatures with their
certificates, and the assemblies of .NET assembly stores.

```sh
cargo run --release --example unpack -- app.apk out/
```

## Status

Unreleased; see `CHANGELOG.md`.

## License

Apache-2.0. See `LICENSE` and `NOTICE`.
