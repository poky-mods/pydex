# Changelog

All notable changes to PyDex are documented here. This project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
