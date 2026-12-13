"""Round-trip guarantees: preserve mode byte identity, canonical rebuilds, patching.

These are the properties the library is judged by:

* an untouched file must serialise back to the exact same bytes (preserve mode);
* a canonical rebuild must be semantically identical (same classes, methods,
  bytecode) and verify clean;
* a same-size patch must change only the patched method.
"""
from __future__ import annotations

import unittest

from support import build_sample_dex, corpus_dex_bytes, has_corpus

import pydex
from pydex.analysis import analyze_method
from pydex.dexfile import DexFile


class PreserveModeTests(unittest.TestCase):
    def test_sample_preserve_is_byte_identical(self):
        data = build_sample_dex()
        dex = DexFile.from_bytes(data)
        rebuilt = dex.to_bytes(preserve_layout=True)
        self.assertEqual(rebuilt, data)

    def test_corpus_preserve_is_byte_identical(self):
        if not has_corpus():
            self.skipTest("corpus DEX not available")
        data = corpus_dex_bytes()
        dex = DexFile.from_bytes(data)
        rebuilt = dex.to_bytes(preserve_layout=True)
        self.assertEqual(len(rebuilt), len(data))
        self.assertEqual(rebuilt, data)

    def test_preserve_keeps_checksum_and_signature_valid(self):
        if not has_corpus():
            self.skipTest("corpus DEX not available")
        dex = DexFile.from_bytes(corpus_dex_bytes())
        rebuilt = DexFile.from_bytes(dex.to_bytes(preserve_layout=True))
        self.assertTrue(rebuilt.checksum_ok())
        self.assertTrue(rebuilt.signature_ok())


class CanonicalRebuildTests(unittest.TestCase):
    def test_sample_rebuild_is_stable(self):
        data = build_sample_dex()
        dex = DexFile.from_bytes(data)
        first = dex.to_bytes(preserve_layout=False)
        second = DexFile.from_bytes(first).to_bytes(preserve_layout=False)
        self.assertEqual(first, second, "canonical rebuild must be deterministic")

    def test_corpus_rebuild_verifies_and_preserves_semantics(self):
        if not has_corpus():
            self.skipTest("corpus DEX not available")
        original = DexFile.from_bytes(corpus_dex_bytes())
        rebuilt_bytes = original.to_bytes(preserve_layout=False)
        rebuilt = DexFile.from_bytes(rebuilt_bytes, "rebuilt.dex")

        self.assertEqual(rebuilt.verify(deep=True), [])
        self.assertEqual(len(rebuilt.classes), len(original.classes))
        self.assertEqual(len(rebuilt.methods), len(original.methods))
        self.assertEqual(len(rebuilt.strings), len(original.strings))
        self.assertEqual(len(rebuilt.types), len(original.types))
        self.assertEqual(len(rebuilt.protos), len(original.protos))
        self.assertEqual(len(rebuilt.fields), len(original.fields))

        original_classes = {cls.class_type: cls for cls in original.classes}
        rebuilt_classes = {cls.class_type: cls for cls in rebuilt.classes}
        self.assertEqual(sorted(original_classes), sorted(rebuilt_classes))

        compared = 0
        for class_type, class_def in original_classes.items():
            other = rebuilt_classes[class_type]
            self.assertEqual(class_def.access_flags, other.access_flags)
            self.assertEqual(class_def.superclass, other.superclass)
            self.assertEqual(tuple(class_def.interfaces), tuple(other.interfaces))
            for method in class_def.methods:
                twin = other.find_method(method.name, method.parameters, method.return_type)
                self.assertIsNotNone(twin, "%s->%s missing after rebuild" % (class_type, method.name))
                left = method.implementation()
                right = twin.implementation()
                if left is None:
                    self.assertIsNone(right)
                    continue
                self.assertEqual(left.register_count, right.register_count)
                self.assertEqual(left.assemble(), right.assemble(),
                                 "bytecode changed for %s" % method.ref.descriptor)
                compared += 1
        self.assertEqual(compared, 7062)


class PatchTests(unittest.TestCase):
    def _first_const4(self, dex):
        for _class_def, method in dex.all_methods():
            implementation = method.implementation()
            if implementation is None:
                continue
            for index, instruction in enumerate(implementation.instructions):
                if instruction.name == "const/4":
                    return method, implementation, index
        return None, None, None

    def test_same_size_patch_survives_preserve_roundtrip(self):
        if not has_corpus():
            self.skipTest("corpus DEX not available")
        data = corpus_dex_bytes()
        dex = DexFile.from_bytes(data)
        method, implementation, index = self._first_const4(dex)
        self.assertIsNotNone(method)
        old_literal = implementation.instructions[index].operands["lit"]
        new_literal = 1 - old_literal if old_literal in (0, 1) else 0
        pydex.patch_method_instructions(
            implementation,
            [(index, pydex.Instruction.of("const/4", A=implementation.instructions[index].operands["A"],
                                          lit=new_literal))],
        )
        rebuilt = DexFile.from_bytes(dex.to_bytes(preserve_layout=True))
        twin = rebuilt.find_method(method.ref.descriptor)
        self.assertIsNotNone(twin)
        patched = twin[1].implementation()
        self.assertEqual(patched.instructions[index].operands["lit"], new_literal)
        self.assertTrue(rebuilt.checksum_ok())
        self.assertTrue(rebuilt.signature_ok())
        self.assertEqual(rebuilt.verify(deep=True), [])

    def test_patch_opcode_helper(self):
        dex = DexFile.from_bytes(build_sample_dex())
        method = dex.get_class("Lcom/example/Probe;").find_method("double")
        implementation = method.implementation()
        # add-int/lit8 -> a different 22b opcode of the same size
        replacements = [insn.name for insn in implementation.instructions]
        self.assertIn("add-int/lit8", replacements)
        index = replacements.index("add-int/lit8")
        pydex.patch_opcode(implementation, index, "mul-int/lit8")
        self.assertEqual(implementation.instructions[index].name, "mul-int/lit8")

    def test_patch_opcode_rejects_size_change(self):
        dex = DexFile.from_bytes(build_sample_dex())
        implementation = dex.get_class("Lcom/example/Probe;").find_method("answer").implementation()
        with self.assertRaises(pydex.InstructionError):
            pydex.patch_opcode(implementation, 0, "const-wide")

    def test_insert_and_rebuild(self):
        dex = DexFile.from_bytes(build_sample_dex())
        builder = pydex.DexBuilder.from_dexfile(dex)
        class_def = builder.get_or_add_class("Lcom/example/Probe;")
        method = class_def.find_method("answer")
        implementation = method.implementation
        implementation.insert(0, pydex.Instruction.of("nop"))
        rebuilt = DexFile.from_bytes(builder.to_bytes())
        twin = rebuilt.get_class("Lcom/example/Probe;").find_method("answer")
        names = [insn.name for insn in twin.implementation().instructions]
        self.assertEqual(names[0], "nop")
        self.assertEqual(names[1], "const/16")


class ApkRoundTripTests(unittest.TestCase):
    def test_apk_with_patched_dex(self):
        from support import CORPUS_APK
        import os

        if not os.path.exists(CORPUS_APK):
            self.skipTest("corpus APK not available")
        apk = pydex.ApkFile.from_file(CORPUS_APK)
        dex = apk.get_dex("classes.dex")
        entry_names = set(apk.list_entries())

        class_def = dex.get_class("Landroid/app/AppComponentFactory;")
        self.assertIsNotNone(class_def)

        # structural change: add a class, then rebuild the APK
        builder = pydex.DexBuilder.from_dexfile(dex)
        added = builder.add_class("Lcom/pydex/Injected;", superclass="Ljava/lang/Object;")
        method = added.add_method("value", "I", (), access_flags=0x9)
        method.set_body(
            [pydex.Instruction.of("const/16", A=0, lit=7), pydex.Instruction.of("return", A=0)],
            register_count=1,
        )
        apk.set_dex("classes.dex", pydex.DexFile.from_bytes(builder.to_bytes()))
        repacked = pydex.ApkFile.from_bytes(apk.to_bytes())

        self.assertEqual(set(repacked.list_entries()), entry_names)
        rebuilt_dex = repacked.get_dex("classes.dex")
        self.assertIsNotNone(rebuilt_dex.get_class("Lcom/pydex/Injected;"))
        self.assertEqual(rebuilt_dex.verify(deep=True), [])


if __name__ == "__main__":
    unittest.main()
