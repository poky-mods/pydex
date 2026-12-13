# PyDex — project notes

Pure-Python Android DEX/APK reader, writer, patcher and analyzer (`pydex/`).

## Testing

Local runs are intentionally cheap — **do not run the full corpus suite locally**,
it takes ~4 minutes and a lot of RAM. CI does that work instead.

```sh
PYDEX_FAST=1 python -m unittest discover -s tests -p "test_*.py"   # seconds, skips heavy tests
python -m unittest discover -s tests -p "test_*.py"                # full run (~4 min, CI only)
```

- `PYDEX_FAST=1` makes `support.has_corpus()` / `has_reference()` return False,
  so every corpus/JVM test skips cleanly.
- Corpus fixtures are committed at `tests/fixtures/corpus.dex` and
  `tests/fixtures/corpus.apk`; `support.py` prefers them and falls back to the
  local `work/apk/classes.dex` / `uploads/*.apk` working copies.

## dexlib2 parity harness

`tests/test_reference.py` compares our dump against upstream dexlib2 via
`tools/reference/RefDump.java`.

- Build once with `sh tools/build_reference.sh` (needs a JDK). CI does this.
- `reference/` is gitignored, so the script stages everything it needs there.
  `tools/reference/dexlib2-master.jar` **is committed on purpose**: CI must
  compile against the same dexlib2 build the assertions were validated with,
  otherwise a different release can change the dump format. The script copies
  it into `reference/javaref/` because `support.reference_classpath()` only
  looks there (leaving it in `tools/` compiles but fails at runtime).
- Guava / jsr305 come from Maven Central at the same pinned versions as the
  vendored jars; the script skips any jar that already exists.
- **Never recompile or re-run the JVM per test.** A full corpus dump costs ~60 s
  in the JVM and ~22 s in Python. `support.reference_dump()` memoises on
  (path, mtime, size, mode); add cases through it, not via `subprocess`.
- Tiers: structural compare runs by default; the 482k-line full audit is opt-in
  via `PYDEX_REFERENCE_FAST=0`.
- Parity is exact: `dexdump` must render `None` as `null` (see `_nullable`), and
  debug payloads must mirror `RefDump.describeDebug` (only line numbers and
  start-local get a payload).

## Conventions

- Stay standard-library only; tests are plain `unittest`.
- `pydex/dexdump.py` output format is a compatibility surface for the reference
  harness — change it and the parity tests must be updated together.
- Preserve-mode writing (`to_bytes(preserve_layout=True)`) is byte-identical to
  the input; canonical rebuild must still verify and preserve semantics.
