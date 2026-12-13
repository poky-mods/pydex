"""Shared test fixtures: locate the corpus APK and build small synthetic DEXes.

The suite is pure standard library (``unittest``) and runs offline.  Tests that
need the real-world APK skip automatically when the fixture is absent, so the
suite stays usable in a fresh checkout.
"""
from __future__ import annotations

import functools
import os
import sys
import unittest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

#: Real-world corpus used throughout the suite (NT Manager 1.0.0, 1129 classes).
CORPUS_APK = os.path.join(PROJECT_ROOT, "uploads", "NT Manager_1.0.0.apk")
CORPUS_DEX = os.path.join(PROJECT_ROOT, "work", "apk", "classes.dex")

#: Reference dexlib2 harness (compiled from the google/smali clone).
REFERENCE_CLASSES = os.path.join(PROJECT_ROOT, "reference", "javaref", "classes")
REFERENCE_LIBS = os.path.join(PROJECT_ROOT, "reference", "javaref", "lib")


def has_corpus() -> bool:
    return os.path.exists(CORPUS_DEX)


def has_reference() -> bool:
    """True when the compiled dexlib2 harness and a JVM are available."""
    if not os.path.isdir(REFERENCE_CLASSES):
        return False
    if not os.path.exists(os.path.join(REFERENCE_CLASSES, "RefDump.class")):
        return False
    for path in ("/usr/bin/java", "/bin/java"):
        if os.path.exists(path):
            return True
    return False


def require_corpus(test: unittest.TestCase) -> None:
    if not has_corpus():
        test.skipTest("corpus DEX not available (%s)" % CORPUS_DEX)


def require_reference(test: unittest.TestCase) -> None:
    if not has_reference():
        test.skipTest("dexlib2 reference harness not built")


def reference_classpath() -> str:
    """Classpath for the compiled ``RefDump`` harness (jar first, then libs)."""
    harness_root = os.path.dirname(REFERENCE_CLASSES)
    parts = [REFERENCE_CLASSES, os.path.join(harness_root, "google-dexlib2-master.jar")]
    if os.path.isdir(REFERENCE_LIBS):
        parts.extend(
            os.path.join(REFERENCE_LIBS, name)
            for name in sorted(os.listdir(REFERENCE_LIBS))
            if name.endswith(".jar")
        )
    return os.pathsep.join(parts)


@functools.lru_cache(maxsize=16)
def _reference_dump_cached(path: str, mtime_ns: int, size: int, full: bool) -> str:
    import subprocess

    command = ["java", "-cp", reference_classpath(), "RefDump", path]
    if full:
        command.append("--full")
    completed = subprocess.run(command, capture_output=True, text=True, timeout=900, check=False)
    if completed.returncode != 0:
        raise AssertionError("RefDump failed: %s" % completed.stderr[-2000:])
    return completed.stdout


def reference_dump(path: str, full: bool = False) -> str:
    """Run the dexlib2 reference dumper, memoised per (file, mtime, size, mode).

    A full dump of the corpus costs ~60 s inside the JVM and a structural dump
    ~7 s, so callers must never pay that twice for the same input.
    """
    stat = os.stat(path)
    return _reference_dump_cached(path, stat.st_mtime_ns, stat.st_size, full)


def corpus_dex_bytes() -> bytes:
    with open(CORPUS_DEX, "rb") as handle:
        return handle.read()


def build_sample_dex():
    """Build a tiny, complete DEX with a class, a field and two methods.

    Returns the serialised bytes.  Exercises pools, class data, code items and
    annotations without needing any fixture on disk.
    """
    import pydex

    builder = pydex.DexBuilder()
    cls = builder.add_class("Lcom/example/Probe;", superclass="Ljava/lang/Object;")
    cls.add_field("counter", "I", access_flags=0x9, static_value=pydex.PrimitiveValue.int(7))
    method = cls.add_method("answer", "I", (), access_flags=0x9)
    method.set_body(
        [
            pydex.Instruction.of("const/16", A=0, lit=42),
            pydex.Instruction.of("return", A=0),
        ],
        register_count=1,
    )
    doubler = cls.add_method("double", "I", ("I",), access_flags=0x9)
    doubler.set_body(
        [
            pydex.Instruction.of("add-int/lit8", A=0, B=0, lit=1),
            pydex.Instruction.of("return", A=0),
        ],
        register_count=1,
    )
    return builder.to_bytes()
