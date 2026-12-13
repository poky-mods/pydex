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

## Packaging and releases

- `pyproject.toml` is the single source of truth; the version is read dynamically
  from `pydex.__version__`, so **bump that and nothing else**.
- The published artifact is the library only: `packages = ["pydex"]`. The CI
  build job asserts the wheel contains `pydex/` + `*.dist-info` and nothing else,
  and that the sdist ships no `tests/` or `tools/`.
- `tests/fixtures/*` and `tools/reference/*` are test/harness data. They belong
  in the repo, never in a release artifact — see `NOTICE.md` for provenance.
- Release: push a `v*` tag matching `pydex.__version__`. `release.yml` fails if
  the tag and the package version disagree, rebuilds sdist+wheel, smoke-installs
  the wheel in a venv, writes `SHA256SUMS.txt`, then publishes via `gh`.
  It is idempotent — re-running a tag uploads with `--clobber` **and** rewrites
  the notes via `gh release edit`.
- **Release notes come from CHANGELOG.md, not `--generate-notes`.** This repo
  commits straight to `main` with no PRs, so GitHub's generator has nothing to
  summarise and emits only a "Full Changelog" link — that is what v1.0.0 shipped
  the first time. `tools/release_notes.py` pulls the `## <version>` section and
  appends install/checksum instructions plus a compare link when a previous tag
  exists. Consequence: **every release needs a `## <version>` heading in
  CHANGELOG.md**, otherwise the workflow fails on purpose rather than publishing
  blank notes.
- Tagging is done through the API (`gh api repos/.../git/refs`), because pushing
  a tag requires the new workflow file to already be on the tagged commit — a
  re-tag of an older commit runs the *old* `release.yml`.
- No third-party release actions (no `softprops/action-gh-release`): the runner's
  preinstalled `gh` CLI is used instead.

## CI

`.github/workflows/ci.yml` runs on every push (`poky-mods/pydex`):

- **Unit tests** — 165 tests on the committed fixtures, `test_reference` excluded
  (no JVM in that job). Runs on the latest stable CPython only (`3.15`); bump
  that pin when a new stable lands. Because only the newest interpreter is
  tested, `requires-python = ">=3.9"` is not enforced by CI - keep the code
  3.9-compatible by hand (no `match`, no `X | Y` runtime annotations, no
  `itertools.batched`) or raise the floor.
- **dexlib2 parity** — builds the harness, smoke-runs `RefDump`, then runs all 8
  parity tests with `PYDEX_REFERENCE_FAST=0` so the full 482k-line audit runs too.
- **Build distributions** — `python -m build` plus the wheel/sdist content
  assertions above; uploads `dist/` as an artifact.

Both test jobs **fail on any skip** (`grep "skipped="`). A skip means a fixture or the
harness is missing, and a green build that ran nothing is worse than a red one.
Adding a new intentional opt-in tier means CI must be told to run it, otherwise
its skips will trip the guard.

```sh
gh run list --repo poky-mods/pydex
gh run watch --repo poky-mods/pydex        # follow the latest push live
gh run view <id> --repo poky-mods/pydex --log-failed
```

## Conventions

- Stay standard-library only; tests are plain `unittest`.
- **Validate before allocating.** Header counts (`*_ids_size`, `class_defs_size`)
  are untrusted 32-bit fields. Check `off + count * item_size <= len(buffer)`
  *first*, then allocate/loop — otherwise a crafted file surfaces as
  `MemoryError` or a bare `struct.error` instead of `DexParseError`. Pool caches
  are dicts (lazy decode) so no per-entry allocation happens at all.
- Scope note: the DEX engine does **not** and should not sign APKs. dexlib2
  doesn't either — `apksigner`/`zipalign` are build-tools' job. `strip_signatures()`
  plus "re-sign downstream" is the intended pipeline, not a gap.
- `pydex/dexdump.py` output format is a compatibility surface for the reference
  harness — change it and the parity tests must be updated together.
- **Supported DEX versions live in one place**: `header.SUPPORTED_VERSIONS =
  (35, 37, 38, 39, 40, 41)` — i.e. 035 (min) through 041 (max). 036 is
  deliberately absent (never shipped); anything outside the tuple raises
  `UnsupportedFeatureError`. `DexBuilder.from_dexfile()` preserves the source
  version, but a bare `DexBuilder()` defaults to 35 — pass
  `DexBuilder(version=...)` when constructing from scratch for a newer file.
- **041 is the container format.** Header grows to `0x78`
  (`HEADER_SIZE_V41`), `container_size`/`header_offset` are appended after
  `data_size`/`data_off` (which are unused and written as 0), `file_size` is the
  distance to the next logical header, and every offset is container-relative.
  Checksum/SHA-1 still cover only that logical file's own `file_size` bytes —
  see `DexFile._integrity_bytes()`. Parsing several logical files is
  `pydex/container.py` (`DexContainer`); do **not** re-add a "strings must come
  after this header" check, because containers legitimately share string data
  between logical files. A logical file inside a multi-file container cannot be
  written on its own (`to_bytes()` raises `UnsupportedFeatureError`); merging
  logical files into one shared-payload container is not implemented.
- **Mind the two "container" predicates**: `DexHeader.has_container` (the header
  carries the 041 fields) is not `DexFile.is_container` (the file is a container
  entry). Both exist; picking the wrong one is an easy `AttributeError`.
- Preserve-mode writing (`to_bytes(preserve_layout=True)`) is byte-identical to
  the input; canonical rebuild must still verify and preserve semantics.
  Setting `builder.version = 41` on a pre-041 file does work: the canonical
  writer rebases offsets and emits a valid single-entry container.
- **Git gotcha**: the app's git index can omit a path that upstream still tracks,
  so `git_commit` reports "no local changes" and the deletion never happens.
  This bit us on `.polydev/` (tracked upstream *and* listed in `.gitignore`).
  Remove such paths through the GitHub Contents API, e.g.
  `gh api -X DELETE repos/poky-mods/pydex/contents/<path> -f message=... -f sha=<blob sha> -f branch=main`.
  Re-pushing a tag also needs the API (`gh api repos/.../git/refs`), since the
  terminal has no repo.
