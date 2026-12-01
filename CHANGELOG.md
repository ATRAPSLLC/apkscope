# Changelog

All notable changes to the `apkscope` crate are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `zip`: ZIP archives as Android reads them: the end records and ZIP64, the
  central directory with duplicates kept and ranked, local headers, data
  descriptors, the APK Signing Block's place, bounded inflate, notes for
  every disagreement, and per Android release (5 to 17) what the platform
  refuses and how it reads an entry's method.
- `dex`: DEX files 035 to 041 and the 041 container: header, map, id tables,
  MUTF-8 strings, classes and members, code items, try blocks and handlers,
  debug info, annotations and system annotations, encoded values, call
  sites, method handles, hidden API flags, string roles, imports, member
  keys, and `Dex::audit` against ART's verifier rules.
- `dalvik`: the instruction decoder for every format, payloads, control flow
  facts, the re-encoder, and `dexdump`-format text.
- `apk`: the manifest and resource table entries, DEX entries in ART's load
  order, native libraries.
- `res`: chunk headers, string pools (UTF-8 and UTF-16, styles, Android's
  string decoding and length recovery) with each check by which a release
  refuses a pool, typed values, and `aapt2`'s value text.
- `axml`: binary XML: the prelude scan and node walk of `ResXMLTree`, the
  refusal per release, events, children, attributes by id or name, flag
  extensions, the audit, `aapt2 dump xmltree` text and XML text.
- `arsc`: resource tables: the loader's walk with each check by which a
  release refuses a table (`ResTable` on 5 to 8.1, `LoadedArsc` from 9),
  packages, type specs, sparse and 16-bit offset types, simple, compact
  and map entries (`VerifyResTableEntry`), libraries, overlayables, staged
  aliases; configurations (`ResTable_config`: qualifiers text, BCP 47,
  `compare`, `match`, `isBetterThan`, the CLDR locale data); resolution as
  `AssetManager2` chooses and follows references.
- `manifest`: the manifest as the lite and full package parsers read it:
  `RetrieveAttributes`' ordered lookup by id and `indexOfAttribute` by
  name, the framework's public attributes and manifest styleables,
  `TypedArray` and `XmlBlock` conversions (`coerceToString`,
  `convertValueToInt`), references followed as `ResolveReference` does,
  SDK levels, components, class names, intent filters, export, and the
  refusal per release (package names, SDK levels, integer attributes,
  action names, and the deferred rules decided by the target SDK).
- `axml`: `Axml::descendants`, a pull-parser walk that can skip an
  element's content.
- `sign`: the APK Signing Block (`ZipUtils`' end record search, the
  platform's refusals), v2, v3, v3.1 and v3.2 signers, proof-of-rotation
  lineages, the source stamp, v4 signature files, JAR manifests and
  signature files; content digests (chunked SHA-256 and SHA-512, verity,
  fs-verity) in one streaming pass; per release the schemes and
  algorithms the platform verifies. `Signing` ties them together.
- `bundle`: APK sets (`toc.pb`: variants, APK sets per module, APK
  descriptions), APKM (`info.json`) and XAPK (`manifest.json`, split APKs,
  expansions) archives, and AAB modules; a minimal private JSON reader.
- `wire`: the protobuf wire format, fields as a stream, nested messages read
  by the caller.
- `kotlin`: `kotlin.Metadata` annotations: kind, version, `xs`, `xi`,
  `pn`, `d2`; `d1` decoded (UTF-8 and 7-bit modes) into a caller buffer
  bounded by `Limits::metadata_bytes`; names resolved through the string
  table's records; class, function and property names.
- `jni`: JNI short and long names of native methods (`MangleForJni`).
- `Limits::metadata_bytes`; `Limits::lineage_nodes` now bounds
  `Lineage::levels`.
- `layout`: the view tree (`Layout`, `View`, `ViewKind`), class names as
  the inflater reads them, ids, styles, include targets, `Size`, and every
  attribute; `Arsc::write_resource_name`; `manifest::attribute_id`.
- `proto`: aapt2's protobuf `XmlNode` tree and `ResourceTable`.
- `store`: .NET for Android assembly stores, formats 1 to 3, the ELF
  wrapper (read with goblin), LZ4 and Zstandard images, the format 1
  manifest.
- `Zip::read_as`: an entry's data as a given Android release's resource
  reader or extraction reads it; an entry of unknown method is read as
  stored (its uncompressed size from the data's start) when those bytes
  have its CRC-32, as Android's resource reader reads it.
- `tests/allocation.rs`, `tests/tamper.rs`, `tests/integration.rs`,
  `tests/note_catalogue.rs`, `tests/corpus.rs` (an ignored corpus report).
- `examples/unpack`: unpacks an APK, bundle, DEX file, binary XML document,
  resource table, assembly store or profile into a folder with everything
  the crate reads: a report of every note and unreadable item, the entries
  as Android reads them, the manifest and every XML document as text, the
  resource table, a listing per class with disassembly, Kotlin and JNI
  names, the signatures and certificates, .NET assemblies and profiles.
- `kotlin`: elements left at their default read as `kotlin.Metadata`
  declares them (`kind_value` and `extra_int` return the value);
  `KotlinMetadata::decode` returns `None` for a kind without an encoded
  payload (a multi-file class facade, a synthetic class that is not a
  lambda); `facade_parts` gives a facade's part class names.
- `benches/parse.rs`: walk, read and index times with allocation counts.
- `profile`: ART profiles 010, 015 and 016, profile metadata 002, `.dm`.
- Inflating no longer passes `Limits::inflate_bytes` when the output buffer
  already has more capacity than the bound.
- Inflating input that ends before its final block is `Error::Decompress`,
  not `Error::LimitExceeded`.
- `Dex::audit` checks the order of class definitions only from version 037,
  as ART does.
- A class's member streams end with `Error::BadIndex` at the first index
  past the file's id tables (`ClassData::bounded`), as ART refuses it.
- `NoteKind::MapDuplicateType`: a map list that names a section type twice;
  `Dex::audit` walks each section type once.
- `Arsc` indexes its packages, type chunks and type specifications once
  (within the new `Limits::table_chunks`), so a lookup reads the chunks of
  one type instead of walking the table.
- `DexProfile::flagged_methods`: every flagged method in one pass;
  `method_flags` stops scanning the hot methods past the index asked.
- CRC-32 and Adler-32 are zlib-rs's, and zlib-rs detects CPU features at run
  time (its `std` feature), for the checksums and for inflate.
- `Limits::audit_steps` bounds the checks `Dex::audit` makes per reference
  (class interfaces, prototype parameter lists, string order);
  `NoteKind::AuditIncomplete` says where it stopped.
- `descriptor`: type descriptors and Java names.
- Foundation: `Error`, `Note` and `Notes`, `Limits`, `Platform`, `Table`.
