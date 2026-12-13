# NOTICE

PyDex itself is MIT licensed (see [LICENSE](LICENSE)). This file records
third-party material that is present in the repository but is **not** part of the
PyDex library, and is **not** relicensed under MIT.

## dexlib2 reference harness

`tools/reference/dexlib2-master.jar` — a build of
[dexlib2](https://github.com/google/smali), from the `google/smali` fork, part of
the smali/baksmali project.

```
Copyright (c) 2010 Ben Gruver (JesusFreke)
All rights reserved.
BSD 3-Clause License
```

It is used **only as a test oracle**: CI compiles a small dumper against it and
compares the output with PyDex's own. It is not imported, linked, bundled, or
redistributed in any PyDex release artifact (`sdist`/`wheel` contain `pydex/`
only).

## Test corpus fixtures

`tests/fixtures/corpus.dex` and `tests/fixtures/corpus.apk` are a compiled
Android application used purely as real-world **test input** for compatibility
and round-trip testing.

- Copyright in that application, its code and its resources belongs to its
  original author(s).
- It is included only as opaque test data to validate that PyDex parses and
  rebuilds real-world DEX correctly. It is not modified for redistribution, not
  decompiled into the repository, and carries no implication of endorsement or
  affiliation.
- It is **not** included in any published PyDex release artifact; the sdist and
  wheel ship the `pydex/` package only.

If you are the rights holder and want a fixture removed, open an issue and it
will be replaced with a synthetic equivalent.

## Android Open Source Project

DEX format details and opcode/format tables in `pydex/_opcode_data.py` are
derived from the public Android `dalvik` `dex-format` documentation and from the
dexlib2 sources referenced above.
