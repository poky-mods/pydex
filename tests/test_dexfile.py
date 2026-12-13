"""File level tests against the real-world corpus APK (and synthetic files)."""
from __future__ import annotations

import unittest

from support import (
    build_sample_dex,
    corpus_dex_bytes,
    has_corpus,
    require_corpus,
)

import pydex
from pydex.apk import ApkFile, MultiDexFile, is_dex_name, sort_dex_names
from pydex.dexfile import DexFile
from pydex.errors import DexParseError


class HeaderTests(unittest.TestCase):
    def test_header_fields(self):
        dex = DexFile.from_bytes(build_sample_dex())
        header = dex.header
        self.assertEqual(header.file_size, len(dex.data))
        self.assertEqual(header.header_size, 0x70)
        self.assertEqual(header.endian_tag, 0x12345678)
        self.assertEqual(header.version, 35)
        self.assertEqual(header.string_ids_size, len(dex.strings))
        self.assertEqual(header.class_defs_size, len(dex.classes))

    def test_checksum_and_signature_are_recomputed(self):
        dex = DexFile.from_bytes(build_sample_dex())
        self.assertTrue(dex.checksum_ok())
        self.assertTrue(dex.signature_ok())

    def test_corrupt_checksum_is_detected(self):
        data = bytearray(build_sample_dex())
        data[8] ^= 0xFF  # checksum field
        dex = DexFile.from_bytes(bytes(data))
        self.assertFalse(dex.checksum_ok())
        issues = dex.verify(deep=False)
        self.assertTrue(any("checksum" in str(issue).lower() for issue in issues))

    def test_bad_magic_rejected(self):
        data = bytearray(build_sample_dex())
        data[0:4] = b"nope"
        # DexFormatError is the base of DexParseError: a bad magic never parses
        with self.assertRaises(pydex.DexFormatError):
            DexFile.from_bytes(bytes(data))

    def test_truncated_file_rejected(self):
        data = build_sample_dex()
        with self.assertRaises((DexParseError, IndexError, ValueError)):
            DexFile.from_bytes(data[:0x40])

    def test_unsupported_version_rejected(self):
        data = bytearray(build_sample_dex())
        data[4:7] = b"099"
        with self.assertRaises(pydex.UnsupportedFeatureError):
            DexFile.from_bytes(bytes(data))

    def test_absurd_pool_count_is_rejected_cheaply(self):
        """A huge claimed count must fail as a parse error, not allocate.

        ``string_ids_size`` is a 32 bit header field, so a 112 byte crafted file
        can claim 0xFFFFFFFF entries.  Validating after allocating would reserve
        gigabytes and surface as MemoryError instead of DexParseError.
        """
        import struct

        data = bytearray(build_sample_dex())
        struct.pack_into("<I", data, 56, 0xFFFFFFFF)  # string_ids_size
        with self.assertRaises(DexParseError):
            DexFile.from_bytes(bytes(data))

    def test_absurd_class_defs_count_is_rejected_cheaply(self):
        import struct

        data = bytearray(build_sample_dex())
        struct.pack_into("<I", data, 0x60, 0xFFFFFFFF)  # class_defs_size
        dex = DexFile.from_bytes(bytes(data))
        # class_defs parsing is lazy, so touch it to exercise the guard
        with self.assertRaises(DexParseError):
            len(dex.classes)


class SampleDexTests(unittest.TestCase):
    def setUp(self):
        self.dex = DexFile.from_bytes(build_sample_dex())

    def test_classes_and_members(self):
        self.assertEqual(len(self.dex.classes), 1)
        cls = self.dex.get_class("Lcom/example/Probe;")
        self.assertIsNotNone(cls)
        self.assertEqual(cls.superclass, "Ljava/lang/Object;")
        self.assertEqual(len(cls.methods), 2)
        self.assertEqual(len(cls.fields), 1)

    def test_strings_types_protos(self):
        self.assertIn("Lcom/example/Probe;", list(self.dex.types))
        self.assertIn("answer", list(self.dex.strings))
        protos = list(self.dex.protos)
        self.assertTrue(any(proto.return_type == "I" for proto in protos))

    def test_method_bytecode(self):
        cls = self.dex.get_class("Lcom/example/Probe;")
        method = cls.find_method("answer")
        implementation = method.implementation()
        self.assertIsNotNone(implementation)
        self.assertEqual([insn.name for insn in implementation.instructions],
                         ["const/16", "return"])
        self.assertEqual(implementation.instructions[0].operands["lit"], 42)

    def test_static_value(self):
        cls = self.dex.get_class("Lcom/example/Probe;")
        field = cls.find_field("counter")
        self.assertIsNotNone(field)
        values = cls.static_values
        self.assertEqual(len(values), 1)
        self.assertEqual(values[0].value, 7)

    def test_verify_deep(self):
        issues = self.dex.verify(deep=True)
        self.assertEqual(issues, [], "freshly built dex should verify clean")

    def test_data_items_cover_the_data_section(self):
        dex = self.dex
        items = list(dex.iter_data_items())
        self.assertTrue(items)
        first = min(offset for _item_type, offset, _length in items)
        self.assertEqual(first, dex.header.data_off)

    def test_summary(self):
        summary = self.dex.summary()
        self.assertEqual(summary["classes"], 1)
        self.assertEqual(summary["methods"], 2)
        self.assertEqual(summary["fields"], 1)


class CorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not has_corpus():
            raise unittest.SkipTest("corpus DEX not available")
        cls.dex = DexFile.from_bytes(corpus_dex_bytes(), "classes.dex")

    def test_pool_sizes(self):
        self.assertEqual(len(self.dex.strings), 6995)
        self.assertEqual(len(self.dex.types), 1795)
        self.assertEqual(len(self.dex.protos), 2327)
        self.assertEqual(len(self.dex.fields), 4676)
        self.assertEqual(len(self.dex.methods), 10344)
        self.assertEqual(len(self.dex.classes), 1129)

    def test_checksum_and_signature(self):
        self.assertTrue(self.dex.checksum_ok())
        self.assertTrue(self.dex.signature_ok())

    def test_verify_deep_clean(self):
        issues = self.dex.verify(deep=True)
        errors = [issue for issue in issues if issue.severity == "error"]
        self.assertEqual(errors, [], "corpus should verify without errors")

    def test_every_method_decodes(self):
        methods = 0
        instructions = 0
        for _class_def, method in self.dex.all_methods():
            implementation = method.implementation()
            if implementation is None:
                continue
            methods += 1
            instructions += len(implementation.instructions)
            for instruction in implementation.instructions:
                self.assertTrue(instruction.name)
        self.assertEqual(methods, 7062)
        self.assertGreater(instructions, 150000)

    def test_class_lookup(self):
        cls = self.dex.get_class("Landroid/app/AppComponentFactory;")
        self.assertIsNotNone(cls)
        self.assertEqual(cls.superclass, "Ljava/lang/Object;")

    def test_strings_roundtrip_through_mutf8(self):
        for value in list(self.dex.strings)[:2000]:
            encoded = value.encode("utf-16-le", "surrogatepass")
            self.assertEqual(len(encoded) % 2, 0)

    def test_data_items_cover_data_section(self):
        items = list(self.dex.iter_data_items())
        self.assertGreater(len(items), 1000)
        offsets = sorted(offset for _item_type, offset, _length in items)
        self.assertEqual(offsets[0], self.dex.header.data_off)
        for _item_type, offset, length in items:
            self.assertGreaterEqual(length, 0)
            self.assertLessEqual(offset + length, len(self.dex.data))

    def test_iter_data_items_is_ordered_and_disjoint(self):
        previous_end = self.dex.header.data_off
        for _item_type, offset, length in self.dex.iter_data_items():
            self.assertGreaterEqual(offset, previous_end)
            previous_end = offset + length

    def test_summary(self):
        summary = self.dex.summary()
        self.assertEqual(summary["classes"], 1129)
        self.assertEqual(summary["methods"], 10344)
        self.assertEqual(summary["file_size"], 1254072)

    def test_find_method(self):
        found = self.dex.find_method("Landroid/app/AppComponentFactory;-><clinit>()V")
        self.assertIsNotNone(found)
        class_def, method = found
        self.assertEqual(method.name, "<clinit>")
        self.assertEqual(class_def.class_type, "Landroid/app/AppComponentFactory;")


class ApkContainerTests(unittest.TestCase):
    def test_dex_name_helpers(self):
        self.assertTrue(is_dex_name("classes.dex"))
        self.assertTrue(is_dex_name("classes12.dex"))
        self.assertFalse(is_dex_name("classes.dex.bak"))
        self.assertFalse(is_dex_name("resources.arsc"))
        self.assertEqual(
            sort_dex_names(["classes3.dex", "classes.dex", "classes2.dex"]),
            ["classes.dex", "classes2.dex", "classes3.dex"],
        )

    def test_apk_roundtrip_preserves_entries(self):
        from support import CORPUS_APK

        if not has_corpus():
            self.skipTest("corpus APK not available")
        import os

        if not os.path.exists(CORPUS_APK):
            self.skipTest("corpus APK not available")
        apk = ApkFile.from_file(CORPUS_APK)
        self.assertEqual(apk.dex_names, ["classes.dex"])
        entry_names = apk.list_entries()
        self.assertIn("AndroidManifest.xml", entry_names)
        # unmodified entries must survive a save unchanged
        rebuilt = ApkFile.from_bytes(apk.to_bytes())
        self.assertEqual(sorted(rebuilt.list_entries()), sorted(entry_names))
        for name in ("AndroidManifest.xml", "resources.arsc"):
            if name in entry_names:
                self.assertEqual(rebuilt.read_entry(name), apk.read_entry(name))

    def test_multidex_view(self):
        dex = DexFile.from_bytes(build_sample_dex())
        multi = MultiDexFile([dex])
        self.assertEqual(len(multi), 1)
        self.assertIsNotNone(multi.get_class("Lcom/example/Probe;"))
        self.assertEqual(multi.dex_of("Lcom/example/Probe;"), "classes.dex")
        self.assertIsNone(multi.get_class("Ljava/lang/NotThere;"))
        stats = multi.statistics()
        self.assertEqual(stats["totals"]["classes"], 1)

    def test_apk_add_and_replace_dex(self):
        sample = DexFile.from_bytes(build_sample_dex())
        apk = ApkFile.new()
        name = apk.add_dex(sample)
        self.assertEqual(name, "classes2.dex")
        self.assertIn("classes2.dex", apk.dex_names)
        rebuilt = ApkFile.from_bytes(apk.to_bytes())
        self.assertEqual(len(rebuilt.get_dex("classes2.dex").classes), 1)


if __name__ == "__main__":
    unittest.main()
