# Changelog

All notable changes to PyDex are documented here. This project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 1.1.0 — DEX 041 container format

Android 16 (API 36) added DEX version 041, in which one physical file holds
several *logical* DEX files that can share string and data payloads.

### Added

- `DexHeader` understands the 0x78 byte version 041 header: `container_size`
  and `header_offset` are parsed and serialised, `file_size` is treated as the
  distance to the next logical header, and `data_size`/`data_off` are recognised
  as unused. All offsets now resolve relative to the container start.
- `DexContainer` (`pydex.DexContainer`, `open_container()`,
  `is_dex_container()`) walks every logical file in a physical container and
  verifies the container-wide rules: sizes summing to `container_size`, headers
  that agree on `container_size`/`header_offset`, 4 byte aligned `file_size`
  when another header follows, and sections that stay inside the container.
- `DexFile` gained `header_offset`, `is_container`, `logical_size` and
  `logical_range()`, and verifies checksum/SHA-1 over the logical file's own
  bytes - which is what ART does for containers.
- The layout preserving writer works on version 041 files and handles the absent
  `data_off` when it copies the index area; the canonical writer emits a valid
  single-entry container (`header_size` 0x78, `container_size` = file size,
  `header_offset` 0, `data_off` 0).
- `ApkFile` / `DexEntry` are container aware (`dex_files`, `is_container`) and
  `iter_dex()` expands logical files as `classes.dex[0]`, `classes.dex[1]`, ...
- CLI: `info` prints container/header offsets, `verify` validates a container as
  a whole, and `rebuild` reports a clear error instead of writing a broken file
  when asked to extract one logical file from a multi-file container.

### Changed

- `DexHeader.validate_layout()` gained a `container_size` argument;
  `header_size` is now derived per version via `header_size_for_version()`.
- `DexFile(data, name, header_offset=0)` - existing calls are unchanged.

## 1.0.0 — first stable release

First public, API-stable release of the pure-Python DEX engine.

### Reading

- Full DEX parsing: header, string/type/proto/field/method pools, class defs,
  code items, try/catch handlers, debug info, annotations, encoded arrays,
  method handles, call sites and hidden-API restrictions.
- Every DEX instruction format, including payload pseudo-instructions, decoded
  to structured operands.
- Integrity verification (`DexFile.verify`) covering checksum, signature, layout
  and deep bytecode decoding.
- APK container support with multidex ordering (`ApkFile`, `MultiDexFile`).

### Writing

- **Layout-preserving writer** — byte-identical output when nothing changed;
  recomputes the SHA-1 signature and Adler-32 checksum exactly as `dx`/`d8` do.
- **Canonical writer** — rebuilds pools and sorts them after structural edits.
- `DexBuilder` for adding or replacing classes, fields and methods.

### Editing and analysis

- `MethodImplementation.replace` / `insert` for in-place bytecode patching.
- Patching helpers: `patch_method_instructions`, `patch_opcode`,
  `replace_method_body`, `insert_instructions`, `new_method`,
  `assemble_smali_like`.
- Control flow graphs, register usage, call graph, per-method analysis and DEX
  statistics.

### Tooling

- `pydex` command line: `info`, `verify`, `list`, `dump`, `stats`, `apk`, `dex`,
  `rebuild`, `diff`, `strings`.

### Verification

- Validated against upstream dexlib2: a Java reference dumper is run over a
  real-world 1,129-class DEX and compared line by line — **482,706 / 482,706
  lines identical**, covering classes, fields, methods, instruction operands, try
  blocks and debug items.
- 165 unit tests plus 8 parity tests, run in CI with zero allowed skips.

### Hardening

- Header-declared pool and class-def counts are bounds-checked **before** any
  allocation or loop, so a crafted file raises `DexParseError` instead of
  `MemoryError` or a bare `struct.error`.

### Scope

- APK signing is intentionally out of scope, as it is for dexlib2. Repack, then
  re-sign with Android build-tools (`zipalign` + `apksigner`).
