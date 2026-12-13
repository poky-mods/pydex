"""Parity tests against the dexlib2 reference harness (``RefDump.java``).

Two tiers, because the JVM is expensive:

* **structural** (default) - ~20 s.  Compares pools, classes, fields, methods,
  access flags and register counts.  Catches almost every parsing bug.
* **full** (opt-in, ``PYDEX_REFERENCE_FAST=0``) - ~90 s.  Adds every instruction
  operand, try block and debug item.  This is an audit, not a per-commit gate.

The harness is compiled once into ``reference/javaref/classes``; nothing here
recompiles it or re-runs the JVM for the same input (see ``support.reference_dump``).
"""
import os
import tempfile
import unittest

from support import (
    CORPUS_DEX,
    build_sample_dex,
    has_corpus,
    has_reference,
    reference_dump,
)

import pydex
from pydex.dexdump import dump_dex

#: Full-dump auditing is opt-in: ``PYDEX_REFERENCE_FAST=0 python -m unittest ...``
RUN_FULL_AUDIT = os.environ.get("PYDEX_REFERENCE_FAST", "1") != "1"


def py_dump(dex, full: bool) -> str:
    import io

    buffer = io.StringIO()
    dump_dex(dex, buffer, full=full)
    return buffer.getvalue()


def assert_same_dump(case: unittest.TestCase, reference: str, candidate: str) -> None:
    """Fast whole-string compare; only walk lines when they actually differ."""
    if reference == candidate:
        return
    ref_lines = reference.splitlines()
    cand_lines = candidate.splitlines()
    case.assertEqual(
        len(ref_lines),
        len(cand_lines),
        "line count differs: dexlib2 %d vs pydex %d" % (len(ref_lines), len(cand_lines)),
    )
    for index, (left, right) in enumerate(zip(ref_lines, cand_lines)):
        if left != right:
            case.fail(
                "first difference at line %d\n  dexlib2: %s\n  pydex  : %s"
                % (index + 1, left, right)
            )


class SampleDexParityTests(unittest.TestCase):
    """The synthetic fixture must round-trip through dexlib2 identically."""

    @classmethod
    def setUpClass(cls):
        if not has_reference():
            raise unittest.SkipTest("dexlib2 reference harness not built")
        cls._directory = tempfile.TemporaryDirectory()
        cls.path = os.path.join(cls._directory.name, "sample.dex")
        with open(cls.path, "wb") as handle:
            handle.write(build_sample_dex())

    @classmethod
    def tearDownClass(cls):
        cls._directory.cleanup()

    def test_structure_matches_dexlib2(self):
        # non-full: pools, classes, fields, methods, flags, register counts
        reference = reference_dump(self.path, full=False)
        candidate = py_dump(pydex.DexFile.from_file(self.path), full=False)
        assert_same_dump(self, reference, candidate)

    def test_full_dump_matches_dexlib2(self):
        # the fixture is tiny, so the full dump is cheap here
        reference = reference_dump(self.path, full=True)
        candidate = py_dump(pydex.DexFile.from_file(self.path), full=True)
        assert_same_dump(self, reference, candidate)


class CorpusStructuralParityTests(unittest.TestCase):
    """Corpus structure must match dexlib2 (the fast, always-on tier)."""

    @classmethod
    def setUpClass(cls):
        if not has_corpus():
            raise unittest.SkipTest("corpus DEX not available")
        if not has_reference():
            raise unittest.SkipTest("dexlib2 reference harness not built")
        # one JVM run + one Python parse, shared by both assertions below
        cls.reference = reference_dump(CORPUS_DEX, full=False)
        cls.candidate = py_dump(pydex.DexFile.from_file(CORPUS_DEX), full=False)

    def test_structure_matches_dexlib2(self):
        assert_same_dump(self, self.reference, self.candidate)

    def test_header_counts_match(self):
        # the HEADER record carries pool sizes on both sides
        self.assertEqual(self.reference.splitlines()[0], self.candidate.splitlines()[0])


@unittest.skipUnless(RUN_FULL_AUDIT, "set PYDEX_REFERENCE_FAST=0 to run the full dexlib2 audit")
class CorpusFullDumpTests(unittest.TestCase):
    """Every instruction operand, try block and debug item versus dexlib2."""

    @classmethod
    def setUpClass(cls):
        if not has_corpus():
            raise unittest.SkipTest("corpus DEX not available")
        if not has_reference():
            raise unittest.SkipTest("dexlib2 reference harness not built")
        cls.reference = reference_dump(CORPUS_DEX, full=True)
        cls.candidate = py_dump(pydex.DexFile.from_file(CORPUS_DEX), full=True)

    def test_full_dump_matches_dexlib2(self):
        assert_same_dump(self, self.reference, self.candidate)

    def test_record_counts_match(self):
        import collections

        def counts(text):
            return collections.Counter(line.split("\t")[0].split(" ")[0] for line in text.splitlines())

        self.assertEqual(counts(self.reference), counts(self.candidate))


class ReferenceRoundTripTests(unittest.TestCase):
    """Files written by PyDex must be readable by dexlib2."""

    @classmethod
    def setUpClass(cls):
        if not has_corpus():
            raise unittest.SkipTest("corpus DEX not available")
        if not has_reference():
            raise unittest.SkipTest("dexlib2 reference harness not built")
        cls._directory = tempfile.TemporaryDirectory()

    @classmethod
    def tearDownClass(cls):
        cls._directory.cleanup()

    def test_rebuilt_corpus_is_readable_by_dexlib2(self):
        rebuilt = os.path.join(self._directory.name, "rebuilt.dex")
        with open(rebuilt, "wb") as handle:
            handle.write(pydex.DexFile.from_file(CORPUS_DEX).to_bytes())
        reference = reference_dump(rebuilt, full=False)
        self.assertTrue(reference.startswith("HEADER "))
        self.assertEqual(
            reference.splitlines()[0],
            py_dump(pydex.DexFile.from_file(rebuilt), full=False).splitlines()[0],
        )

    def test_patched_dex_reads_back_in_dexlib2(self):
        dex = pydex.DexFile.from_file(CORPUS_DEX)
        target = None
        for class_def in dex.classes:
            if target:
                break
            for method in class_def.methods:
                if method.code_item() is None:
                    continue
                implementation = method.implementation()
                for index, instruction in enumerate(implementation.instructions):
                    if instruction.name in ("const/4", "const/16") and not instruction.is_payload:
                        target = (implementation, index, instruction, method)
                        break
                if target:
                    break
        self.assertIsNotNone(target, "corpus has no const instruction to patch")

        implementation, index, instruction, method = target
        mnemonic = instruction.name
        new_literal = 5 if instruction.operands["lit"] != 5 else 6
        pydex.patch_opcode(implementation, index, mnemonic, lit=new_literal)
        self.assertEqual(implementation.instructions[index].operands["lit"], new_literal)

        patched = os.path.join(self._directory.name, "patched.dex")
        with open(patched, "wb") as handle:
            handle.write(dex.to_bytes())
        reference = reference_dump(patched, full=False)
        self.assertTrue(reference.startswith("HEADER "))

        reread = pydex.DexFile.from_file(patched)
        relocated = reread.get_class(method.class_type).find_method(
            method.name, method.parameters, method.return_type
        )
        self.assertIsNotNone(relocated, "patched method vanished after rewrite")
        self.assertEqual(relocated.implementation().instructions[index].operands["lit"], new_literal)


if __name__ == "__main__":
    unittest.main()
