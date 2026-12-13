# PyDex

[![CI](https://github.com/poky-mods/pydex/actions/workflows/ci.yml/badge.svg)](https://github.com/poky-mods/pydex/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Pure-Python **DEX/APK reader, writer, patcher and analyzer** — standard library
only, no native code, no dependencies.

PyDex parses, verifies, edits and rebuilds Dalvik executables and the APK
containers they live in. Its output is checked line-by-line against
[dexlib2](https://github.com/google/smali), the library Android's own toolchain
is built on: **482,706 / 482,706 dump lines identical** over a real-world
1,129-class app.

---

## Table of contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Core concepts](#core-concepts)
- [API reference](#api-reference)
  - [Opening a file](#opening-a-file)
  - [`DexFile`](#dexfile)
  - [Classes, methods and fields](#classes-methods-and-fields)
  - [Bytecode and code items](#bytecode-and-code-items)
  - [Patching helpers](#patching-helpers)
  - [`DexBuilder`](#dexbuilder)
  - [APK and multidex](#apk-and-multidex)
  - [DEX 041 containers](#dex-041-containers)
  - [Analysis](#analysis)
  - [Errors](#errors)
- [Recipes](#recipes)
- [Command line](#command-line)
- [Verification](#verification)
- [Scope and limitations](#scope-and-limitations)
- [Performance](#performance)
- [Development](#development)
- [License](#license)

---

## Features

| | |
|---|---|
| **Complete DEX model** | Header, string/type/proto/field/method pools, class defs, code items, try/catch, debug info, annotations, encoded arrays, method handles, call sites, hidden-API restrictions. |
| **Every instruction format** | All DEX formats including payload pseudo-instructions, decoded to structured operands and re-encoded exactly. |
| **Two writers** | Layout-preserving output is **byte-identical** to the input when nothing changed. The canonical writer rebuilds and de-duplicates pools after structural edits. Both recompute the SHA-1 signature and Adler-32 checksum the way `dx`/`d8`/dexlib2 do. |
| **Patching** | Replace instructions, insert code, hook an opcode, swap a method body, or assemble smali-like source. |
| **APK + multidex** | Read, patch and repack APKs; keeps DEX load order and strips stale signatures. |
| **Static analysis** | Control-flow graphs, register usage, call graphs, override resolution, statistics. |
| **CLI included** | `pydex` and `python -m pydex` expose the same functionality. |

## Requirements

- Python **3.9+**
- Nothing else — the entire library is standard library.

## Installation

PyDex is distributed as a GitHub release (not on PyPI yet). Grab the wheel and
its checksum from the [releases page](https://github.com/poky-mods/pydex/releases):

```sh
pip install pydex-1.0.0-py3-none-any.whl
```

From source:

```sh
git clone https://github.com/poky-mods/pydex
cd pydex
pip install .
```

Or build the artifacts yourself:

```sh
python -m build            # sdist + wheel in dist/
pip install dist/pydex-1.0.0-py3-none-any.whl
```

You can also use it without installing anything, straight from the checkout:

```sh
python -m pydex --help
```

## Quick start

```python
import pydex

dex = pydex.DexFile.from_file("classes.dex")
print(dex.summary())
# {'name': 'classes.dex', 'version': 35, 'file_size': 1254072, 'strings': 24803,
#  'types': 4752, 'protos': 3106, 'fields': 4200, 'methods': 8913,
#  'classes': 1129, 'method_handles': 0, 'call_sites': 0}

for cls in dex.classes:
    for method in cls.methods:
        impl = method.implementation()          # decoded, editable bytecode
        if impl is None:                        # abstract or native
            continue
        for insn in impl.instructions:
            print(insn.name, insn.operands)
```

Patch a method and write it back:

```python
import pydex

dex = pydex.DexFile.from_file("classes.dex")
method = dex.get_class("Lcom/example/Check;").find_method("isPro")
impl = method.implementation()

impl.replace(0, pydex.Instruction.of("const/4", A=0, lit=1))

dex.save("classes-patched.dex")     # layout preserved, checksums recomputed
```

## Core concepts

PyDex has three layers, and knowing which one you need is most of the API.

| Layer | Class | Use it for |
|---|---|---|
| **Read model** | `DexFile` | Inspecting a DEX, wiring up bytecode, small in-place edits. Lazy, immutable structures, but method bodies are editable in place. |
| **Mutable model** | `DexBuilder` | Adding/removing classes, fields and methods. Builds fresh pools and renumbers indices. |
| **Writers** | `DexWriter`, `PreservingDexWriter` | Serialisation. `DexFile.to_bytes()` picks one for you. |

Two write strategies:

- **Preserving** (`to_bytes(preserve_layout=True)`, the default) keeps every
  original offset and only re-encodes what changed. Untouched input is
  byte-for-byte identical, including padding gaps.
- **Canonical** (`to_bytes(preserve_layout=False)`, or `DexBuilder.to_bytes()`)
  lays out from scratch with sorted, de-duplicated pools. Use it after
  structural changes.

Both finish by recomputing the SHA-1 signature (bytes 32..end) and the Adler-32
checksum (bytes 12..end).

## API reference

Everything public is re-exported from the top-level `pydex` namespace — the
module layout below is for orientation only.

### Opening a file

```python
pydex.DexFile.from_file("classes.dex")     # from a path
pydex.DexFile.from_bytes(data)             # from memory
pydex.DexFile.from_bytes(data, name="x")   # keep a label for messages
pydex.open_dex(path_or_bytes)              # convenience wrapper
```

The constructor accepts `bytes`, `bytearray`, `memoryview` or a `DexBuffer`.
Parsing is lazy: pools and class definitions are decoded on first access.

### `DexFile`

**Summary and identity**

| Member | Description |
|---|---|
| `header` | `DexHeader` — versions, offsets, section sizes. |
| `summary()` | `dict` of counts (see quick start). |
| `name` | Label used in messages and `repr`. |
| `len(dex)` | File size in bytes. |
| `map_items()` | Parsed `map_list`, as a list of `MapItem`. |
| `map_item_for(name)` | One `MapItem` by section name. |

**Pool accessors** — `string(i)`, `type(i)`, `proto(i)`, `field(i)`, `method(i)`,
`method_handle(i)`, plus the raw sequences `.strings`, `.types`, `.protos`,
`.fields`, `.methods`, `.method_handles`, `.call_sites`.

**Classes**

| Member | Description |
|---|---|
| `classes` | `List[DexClassDef]`, in declaration order. |
| `class_map()` | `dict` of descriptor → class. |
| `get_class(descriptor)` | By descriptor (`"Lcom/example/Foo;"`), or `None`. |
| `find_class(name)` | By Java name (`"com.example.Foo"`), or `None`. |
| `classes_in_package(pkg)` | Every class in a package. |
| `all_methods()` | Iterator of `(DexClassDef, DexMethod)`. |
| `all_fields()` | Iterator of `(DexClassDef, DexField)`. |
| `find_method(ref)` | Accepts a `MethodRef` or `"Lcls;->name(params)ret"` string. |

**Integrity**

| Member | Description |
|---|---|
| `verify(deep=True)` | `List[Issue]` — empty means sound. `deep` also decodes every instruction. |
| `is_valid(deep=False)` | Boolean shorthand. |
| `checksum_ok()` | Adler-32 matches the header. |
| `signature_ok()` | SHA-1 matches the header. |

An `Issue` is a named tuple `(severity, message, offset)`; `severity` is
`"error"` or `"warning"` and `str(issue)` renders it for logs.

**Writing**

```python
dex.to_bytes(preserve_layout=True)   # bytes
dex.save("out.dex", preserve_layout=True)
```

### Classes, methods and fields

`DexClassDef`:

```python
cls.class_type          # 'Lcom/example/Check;'
cls.superclass          # 'Ljava/lang/Object;' or None
cls.interfaces          # tuple of descriptors
cls.source_file         # 'Check.java' or None
cls.is_interface, cls.is_abstract, cls.is_enum, cls.is_annotation
cls.access_flags_string # 'public final'
cls.fields, cls.methods
cls.find_field(name, type=None)
cls.find_method(name, parameters=None, return_type=None)
cls.annotations()                    # AnnotationsDirectory or None
cls.class_annotations()              # AnnotationSet or None
cls.field_annotations(field)
cls.method_annotations(method)
cls.parameter_annotations(method)
cls.static_values()                  # encoded static initialisers
cls.describe()                       # human-readable dump
```

`DexMethod`:

```python
method.name, method.parameters, method.return_type, method.class_type
method.proto                 # Proto
method.ref                   # MethodRef
method.is_static, .is_abstract, .is_native, .is_constructor
method.has_code()
method.code_item()           # raw CodeItem or None
method.implementation()      # decoded MethodImplementation or None
method.debug_info()          # DebugInfo or None
```

`DexField`:

```python
field.name, field.type, field.class_type, field.ref
field.is_static, field.access_flags_string
```

### Bytecode and code items

`Instruction` is the editable unit. Operand names are the ones dexlib2 uses,
so they are easy to map back to smali formats.

```python
insn = pydex.Instruction.of("const/16", A=0, lit=42)
insn = pydex.Instruction.of("add-int", A=2, B=0, C=1)
insn = pydex.Instruction.of("return-void")
insn = pydex.Instruction.of("const-string", A=0, index=string_index)

insn.name            # 'const/16'
insn.format          # Format (code units, layout)
insn.operands        # {'A': 0, 'lit': 42}
insn.registers       # (0,)
insn.literal, insn.index, insn.index2, insn.target
insn.is_jump, insn.is_switch, insn.is_return, insn.is_invoke, insn.is_payload
insn.to_smali()      # 'const/16 A=0 lit=42'  (debug helper, operands unresolved)
insn.clone()
```

Invocations take a register list:

```python
pydex.Instruction.invoke("invoke-static", [0, 1], method_index)
```

`MethodImplementation` is a mutable body — a list of instructions plus labels,
try blocks and debug info:

| Member | Description |
|---|---|
| `.instructions` | `List[Instruction]`. |
| `replace(i, *insns)` / `replace_all(insns)` | Also keeps labels, try ranges and debug positions consistent. |
| `insert(i, *insns)` / `remove(i, count=1)` | Shifts labels and debug data. |
| `nop_out(i, count=1)` | Blanks instructions in place. |
| `new_label(...)`, `labels_at(i)`, `label_at(i)`, `set_label(i, label)` | Label management. |
| `find_payloads()`, `switch_for_payload(p)` | Switch/array payload lookup. |
| `widen_branches()` | Promotes `goto`/`goto/16` when a target moves out of range. |
| `assemble()` | Encode to bytes (iterates until layout is stable). |
| `iter_with_offsets()` | `(offset, instruction)` pairs. |

`CodeItem.from_bytes(...)` gives you the undecoded form if you prefer operating
on raw register frames; `MethodImplementation.from_code_item(...)` converts.

### Patching helpers

High-level wrappers that keep encoding invariants intact:

```python
from pydex import (
    patch_opcode, patch_method_instructions,
    insert_instructions, replace_method_body, new_method,
    assemble_smali_like,
)

# Same-size opcode swap, operands preserved unless overridden
patch_opcode(impl, 0, "const/4", lit=1)

# Several replacements, validated atomically before anything is applied
patch_method_instructions(impl, [(0, insn_a), (3, insn_b)])

insert_instructions(impl, 2, [pydex.Instruction.of("nop")])

# Swap a whole body on a parsed method or a builder method
replace_method_body(method, new_impl)
```

`patch_opcode` and `patch_method_instructions` refuse size-changing
replacements, because that would invalidate branch offsets, try ranges and debug
positions. Use `replace_method_body`, or insert and re-assemble, when the size
must change.

Assembling smali-like text:

```python
impl = assemble_smali_like(
    """
    const-string v0, "hello"
    invoke-static {v0}, Ljava/lang/String;->valueOf(Ljava/lang/Object;)Ljava/lang/String;
    return-void
    """.strip().splitlines(),
    dex=dex,            # or builder=builder, to resolve pool references
)
```

`disassemble_to_text(method, dex=None, show_offsets=True)` renders the inverse;
it takes a `DexMethod` and returns labelled text.

### `DexBuilder`

Use the builder when indices can change — adding or removing classes, methods or
fields.

```python
builder = pydex.DexBuilder.from_dexfile(dex)     # copy_classes=True by default
builder = pydex.DexBuilder.from_file("classes.dex")
builder = pydex.DexBuilder()                     # empty, version 35

builder.pools.intern_string("hello")             # explicit pool interning
builder.intern_type("Lcom/example/Foo;")
builder.intern_method("Lcom/example/Foo;", "bar", "V", ())
```

| Member | Description |
|---|---|
| `from_dexfile(dex, copy_classes=True)` | Seed from an existing DEX. |
| `add_class(type, **kwargs)` | New `BuilderClass`. |
| `get_or_add_class(type)` | Idempotent getter. |
| `remove_class(type)` | Boolean. |
| `get_class(type)` | `BuilderClass` or `None`. |
| `find_method(class_type, name, parameters=None)` | Direct lookup. |
| `to_bytes()` / `save(path)` | Canonical rebuild. |

`BuilderClass` — `add_field(name, type, access_flags=0x1, annotations=None,
static_value=None, replace=False)` and `add_method(name, return_type="V",
parameters=(), access_flags=0x1, implementation=None, annotations=None,
parameter_annotations=None, replace=False)`. Both return the existing object
instead of duplicating, unless `replace=True`.

`BuilderMethod.set_body(instructions, register_count=None, try_blocks=None)`
installs a flat instruction list:

```python
builder.get_or_add_class("Lcom/example/Extra;").add_method(
    "answer", "I", (), access_flags=0x9,
).set_body(
    [pydex.Instruction.of("const/16", A=0, lit=42),
     pydex.Instruction.of("return", A=0)],
    register_count=1,
)

new_bytes = builder.to_bytes()
```

### APK and multidex

```python
apk = pydex.ApkFile.from_file("app.apk")
print(apk.dex_names)                    # ['classes.dex', 'classes2.dex']  (property)
print(apk.summary())

entry = apk.get_dex_entry("classes.dex")   # DexEntry
dex = apk.get_dex("classes.dex")           # parsed DexFile
```

| Member | Description |
|---|---|
| `dex_names` *(property)* | DEX entries in load order. |
| `dex_entries` *(property)* | `dict` of name → `DexEntry`. |
| `get_dex_entry(name)` / `get_dex(name)` | Fetch by name (default `"classes.dex"`). |
| `dex_files` / `iter_dex()` | All parsed DEX files. |
| `set_dex(name, dex)` / `add_dex(dex, name=None)` / `remove_dex(name)` | Modify the set. |
| `rebuild_dex(name, preserve_layout=True)` | Re-serialise one entry. |
| `list_entries()`, `read_entry(n)`, `write_entry(n, data)`, `remove_entry(n)` | Raw zip access. |
| `strip_signatures()` | Remove `META-INF` signature entries; returns what was removed. |
| `multidex()` | `MultiDexFile` view across all DEX files. |
| `to_bytes()` / `save(path)` | Repack. |

Repacking:

```python
apk.set_dex("classes.dex", modified_dex)
apk.strip_signatures()
apk.save("app-patched.apk")
```

`MultiDexFile` indexes every class across the archive:

```python
multi = pydex.MultiDexFile.from_file("app.apk")   # or apk.multidex()
multi.get_class("Lcom/example/Foo;")
multi.dex_of("Lcom/example/Foo;")     # which classesN.dex holds it
multi.find_method("Lcom/example/Foo;", "bar")
multi.iter_classes(), multi.iter_methods()
multi.names, multi.statistics()
```

### DEX 041 containers

Android 16 (API 36) introduced the **container** DEX format, magic `dex\n041\0`.
Several logical DEX files share one physical file so they can share string and
data payloads. Compared with earlier versions:

| | DEX ≤ 040 | DEX 041 |
|---|---|---|
| `header_size` | `0x70` | `0x78` |
| `file_size` | size of the file | distance to the next header (or container end) |
| `data_size` / `data_off` | used | unused, written as `0` |
| new fields | — | `container_size`, `header_offset` |
| offsets | relative to the file | relative to the container start |
| checksum / SHA-1 | whole file | that logical file's own `file_size` bytes |

`DexFile` handles a single logical file transparently, and `DexContainer`
walks all of them:

```python
container = pydex.DexContainer.from_file("classes.dex")
print(container.is_container, container.container_size, len(container))

for logical in container:                 # one DexFile per logical file
    print(logical.header.header_offset, len(logical.classes))

container.verify()                        # per-file + container-wide rules
```

| Member | Description |
|---|---|
| `version` / `is_container` *(property)* | Numeric version and whether 041+ layout is used. |
| `container_size` *(property)* | Size of the physical container. |
| `headers` / `dex_files` *(property)* | Parsed headers and logical `DexFile`s. |
| `verify(deep=True)` | Verify every logical file plus cross-file rules. |
| `summary()` | JSON-friendly description of the container. |
| `open_container(path_or_bytes)` | Module-level helper, accepts a path or bytes. |

A pre-041 file is reported as a container with exactly one entry, so
`open_container()` is safe to point at any DEX. `is_dex_container(data)` is a
cheap magic sniff for `041`+.

`ApkFile` is container aware: `DexEntry.dex` is the first logical file,
`DexEntry.dex_files` all of them, and `iter_dex()` yields `classes.dex[0]`,
`classes.dex[1]`, ... for a container entry.

```python
builder = pydex.DexBuilder(version=41)     # write the 0x78 byte header
data = pydex.DexWriter.from_builder(builder).write()   # single entry container
```

A logical file inside a multi-file container cannot be rewritten on its own:
its offsets are container-relative. `to_bytes()` raises
`UnsupportedFeatureError` for that case instead of producing a broken file.

### Analysis

All analysis works on decoded Python objects and is intra-method (no data flow),
so it stays linear in instruction count.

| Function | Returns |
|---|---|
| `analyze_method(method, dex=None, cfg=True)` | `MethodAnalysis` — note it takes a **`DexMethod`**, not an implementation. |
| `registers_used(impl)` | Highest register used + 1. |
| `iter_instruction_uses(impl)` | `InstructionUse(index, instruction, registers_read, registers_written)`. |
| `build_call_graph(dex, include_external=True)` | `CallGraph`. |
| `find_override(dex, class_type, name, parameters)` | Concrete overrides of a virtual method. |
| `dex_statistics(dex)` | Aggregate counts. |

```python
analysis = pydex.analyze_method(method, dex)
analysis.register_count, analysis.registers_used
analysis.instruction_count, analysis.bytecode_size
analysis.calls, analysis.fields_read, analysis.fields_written
analysis.strings, analysis.types_used
analysis.cfg                 # ControlFlowGraph
analysis.as_dict()           # JSON-friendly summary

cfg = analysis.cfg
for block in cfg:            # BasicBlock(start, end, index)
    print(hex(block.start), block.size, block.successors)
cfg.block_at(address)

graph = pydex.build_call_graph(dex)
graph.callers_of("Lcom/example/Check;->isPro()Z")
graph.callees_of("Lcom/example/Check;->isPro()Z")
graph.reachable_from([entry_point])
```

### Errors

Every failure raises a subclass of `DexError`, so one `except` clause is enough:

```
DexError
├── DexFormatError ─── DexParseError
├── DexWriteError ──── PoolOverflowError
├── InstructionError
├── VerificationError
├── ApkError
└── UnsupportedFeatureError
```

```python
try:
    dex = pydex.DexFile.from_file(path)
    issues = dex.verify(deep=True)
except pydex.DexParseError as exc:
    print(exc)                 # includes offset/context where available
```

Malformed input raises `DexParseError` rather than a raw `struct.error` or
`MemoryError`: header counts are bounds-checked before anything is allocated.

## Recipes

**Check a file before trusting it**

```python
dex = pydex.DexFile.from_file("suspect.dex")
issues = dex.verify(deep=True)
for issue in issues:
    print(issue)               # [error] method index out of range at 0x2f1c
bad = bool(issues)
```

**Constant-fold a method down to `return true`**

```python
impl = dex.get_class("Lcom/example/Check;").find_method("isPro").implementation()
impl.replace_all([
    pydex.Instruction.of("const/4", A=0, lit=1),
    pydex.Instruction.of("return", A=0),
])
dex.save("out.dex")
```

**List every method that touches a string**

```python
from pydex import analyze_method

needle = "http://"
for cls, method in dex.all_methods():
    impl = method.implementation()
    if impl is None:
        continue
    analysis = analyze_method(method, dex)
    if any(needle in s for s in analysis.strings):
        print(cls.class_type, method.name)
```

**Add a brand-new class**

```python
builder = pydex.DexBuilder.from_dexfile(dex)
builder.add_class("Lcom/example/Injected;", superclass="Ljava/lang/Object;")
builder.get_class("Lcom/example/Injected;").add_method(
    "hello", "Ljava/lang/String;", (), access_flags=0x9,
).set_body([
    pydex.Instruction.of("const-string", A=0, index=builder.intern_string("hi")),
    pydex.Instruction.of("return", A=0),
], register_count=1)

open("out.dex", "wb").write(builder.to_bytes())
```

**Find subclasses overriding a method**

```python
overrides = pydex.find_override(dex, "Lcom/example/Base;", "run", [])
for method in overrides:
    print(method.class_type)
```

## Command line

Once installed, `pydex` is on your PATH; `python -m pydex` is equivalent.

```sh
pydex --version

pydex info     app.apk                  # header + section summary
pydex verify   classes.dex              # integrity check, exit 1 on problems
pydex verify   classes.dex --shallow    # skip bytecode decoding
pydex stats    classes.dex --json
pydex list     classes.dex classes --filter activity
pydex list     classes.dex methods
pydex list     classes.dex fields
pydex dump     classes.dex isPro        # disassemble a method
pydex dump     app.apk isPro --dex classes2.dex
pydex apk      app.apk --entries
pydex apk      app.apk --json
pydex dex      app.apk -o dex_out       # extract DEX files
pydex rebuild  classes.dex -o rebuilt.dex            # layout preserving
pydex rebuild  classes.dex -o rebuilt.dex --canonical
pydex diff     a.dex b.dex              # structural comparison
pydex strings  classes.dex --filter http
```

Exit codes: `0` success (warnings alone still succeed), `1` verification errors
or a DEX/APK error, `2` an I/O error such as a missing file.

## Verification

Correctness is checked against **real dexlib2**, not just internal round trips.
A Java reference dumper (`tools/reference/RefDump.java`) runs over a real-world
1,129-class app DEX and its output is compared line by line with PyDex's own:

```
482,706 / 482,706 dump lines identical
```

That covers every class, field, method, instruction operand, try block and debug
item. On top of that, CI asserts that a rebuilt DEX is readable by dexlib2 and
that preserve-mode output is byte-identical to its input.

Run the suite yourself:

```sh
python -m unittest discover -s tests -p "test_*.py"
```

Set `PYDEX_FAST=1` to skip the corpus and JVM tests for a quick loop (seconds
instead of minutes). The dexlib2 parity tests additionally need a JDK and the
harness built once with `sh tools/build_reference.sh`.

## Scope and limitations

PyDex is a **DEX engine**. It reads, writes and analyzes Dalvik executables.

- **It does not sign APKs** — and neither does dexlib2. After repacking,
  re-sign with Android build-tools:

  ```sh
  zipalign -f 4 app-patched.apk app-aligned.apk
  apksigner sign --ks release.jks app-aligned.apk
  ```

- **Not a decompiler.** You get structured bytecode, not Java source. For
  smali/Java source, use baksmali/smali or jadx alongside it.
- **No data-flow analysis.** Control flow, register usage and call graphs only;
  no SSA or constant propagation across blocks.
- **Not verified on-device.** Correctness rests on dexlib2 parity and structural
  validation.
- **Containers are read/split, not assembled.** A DEX 041 container is parsed,
  verified and navigated per logical file, and a single-entry container is
  written correctly, but PyDex does not yet merge several logical files into one
  shared-payload container (that needs a container-aware `d8` style linker).

## Performance

Pure Python, so throughput is modest: decoding every method of the 1.25 MB corpus
DEX takes roughly 20 seconds, versus about a minute for the equivalent JVM
reference dump. Structure is parsed lazily and pool caches are sparse, so
`info`/`list`/`stats` on large files stay fast when you never touch bytecode.

## Development

```sh
git clone https://github.com/poky-mods/pydex
cd pydex

PYDEX_FAST=1 python -m unittest discover -s tests -p "test_*.py"   # quick loop
python -m unittest discover -s tests -p "test_*.py"               # full corpus

sh tools/build_reference.sh      # build the dexlib2 parity harness (needs a JDK)
```

Project layout:

```
pydex/          the library
  dexfile.py    read model + verification      builder.py   mutable model
  writer.py     serialisation                   instruction.py  opcode model
  code.py       code items, try/catch, labels   debug.py     debug info
  values.py     encoded values, annotations     pools.py     pool decoding
  apk.py        APK + multidex                  analysis.py  CFG, call graph
  patching.py   high-level edits                cli.py       command line
tests/          unittest suite + committed corpus fixtures
tools/          reference harness and helpers
```

Contributions are welcome. Please keep the library dependency-free and run the
suite before opening a pull request.

## License

MIT — see [LICENSE](LICENSE).

Test fixtures include a small third-party DEX used for compatibility testing; see
[NOTICE.md](NOTICE.md) for provenance.
