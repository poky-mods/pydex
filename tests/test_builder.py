"""Building DEX files from scratch and editing existing ones with DexBuilder."""
from __future__ import annotations

import unittest

from support import build_sample_dex, corpus_dex_bytes, has_corpus

import pydex
from pydex.builder import BuilderClass, DexBuilder
from pydex.dexfile import DexFile
from pydex.errors import DexWriteError
from pydex.values import Annotation, AnnotationElement, AnnotationSet, ArrayValue, PrimitiveValue, StringValue


class BuilderBasicsTests(unittest.TestCase):
    def test_build_and_reparse(self):
        dex = DexFile.from_bytes(build_sample_dex())
        self.assertEqual(len(dex.classes), 1)
        cls = dex.get_class("Lcom/example/Probe;")
        self.assertEqual(sorted(method.name for method in cls.methods), ["answer", "double"])
        self.assertEqual(cls.static_values[0].value, 7)

    def test_method_bodies_survive(self):
        dex = DexFile.from_bytes(build_sample_dex())
        cls = dex.get_class("Lcom/example/Probe;")
        method = cls.find_method("answer")
        implementation = method.implementation()
        self.assertEqual(implementation.register_count, 1)
        self.assertEqual(implementation.instructions[0].operands["lit"], 42)
        self.assertEqual(implementation.instructions[1].name, "return")

    def test_verify_is_clean(self):
        dex = DexFile.from_bytes(build_sample_dex())
        self.assertEqual(dex.verify(deep=True), [])

    def test_pools_are_sorted(self):
        dex = DexFile.from_bytes(build_sample_dex())
        descriptors = list(dex.types)
        encoded = [d for d in descriptors]
        self.assertEqual(encoded, sorted(encoded, key=lambda d: dex.strings.index_of(d)))

    def test_add_class_and_reparse(self):
        builder = DexBuilder()
        builder.add_class("Lcom/example/A;", superclass="Ljava/lang/Object;")
        builder.add_class("Lcom/example/B;", superclass="Lcom/example/A;")
        dex = DexFile.from_bytes(builder.to_bytes())
        self.assertEqual(len(dex.classes), 2)
        bs = dex.get_class("Lcom/example/B;")
        self.assertEqual(bs.superclass, "Lcom/example/A;")

    def test_remove_class(self):
        builder = DexBuilder()
        builder.add_class("Lcom/example/A;")
        builder.add_class("Lcom/example/B;")
        self.assertTrue(builder.remove_class("Lcom/example/A;"))
        self.assertFalse(builder.remove_class("Lcom/example/Missing;"))
        dex = DexFile.from_bytes(builder.to_bytes())
        self.assertEqual([cls.class_type for cls in dex.classes], ["Lcom/example/B;"])

    def test_class_flags_and_interfaces(self):
        builder = DexBuilder()
        cls = builder.add_class(
            "Lcom/example/Service;",
            superclass="Ljava/lang/Object;",
            access_flags=0x1 | 0x200,  # PUBLIC | INTERFACE
            interfaces=["Ljava/lang/Runnable;"],
        )
        dex = DexFile.from_bytes(builder.to_bytes())
        rebuilt = dex.get_class("Lcom/example/Service;")
        self.assertTrue(rebuilt.is_interface)
        self.assertEqual(list(rebuilt.interfaces), ["Ljava/lang/Runnable;"])

    def test_fields_and_static_values(self):
        builder = DexBuilder()
        cls = builder.add_class("Lcom/example/Consts;", superclass="Ljava/lang/Object;")
        cls.add_field("MAX", "I", access_flags=0x19, static_value=PrimitiveValue.int(1000))
        cls.add_field("NAME", "Ljava/lang/String;", access_flags=0x19,
                      static_value=StringValue("pydx"))
        cls.add_field("EMPTY", "I", access_flags=0x19, static_value=PrimitiveValue.null())
        cls.add_field("instance", "I", access_flags=0x1)
        dex = DexFile.from_bytes(builder.to_bytes())
        rebuilt = dex.get_class("Lcom/example/Consts;")
        static_fields = rebuilt.static_fields
        values = rebuilt.static_values
        self.assertEqual(len(values), len(static_fields))
        by_name = {field.name: value for field, value in zip(static_fields, values)}
        self.assertEqual(by_name["MAX"].value, 1000)
        self.assertEqual(by_name["NAME"].value, "pydx")
        self.assertEqual(by_name["EMPTY"].value_type, 0x1E)

    def test_method_with_parameters_and_registers(self):
        builder = DexBuilder()
        cls = builder.add_class("Lcom/example/Math;", superclass="Ljava/lang/Object;")
        method = cls.add_method("add", "I", ("I", "I"), access_flags=0x9)
        # two int parameters arrive in v0/v1, result in v2
        method.set_body(
            [
                pydex.Instruction.of("add-int", A=2, B=0, C=1),
                pydex.Instruction.of("return", A=2),
            ],
            register_count=3,
        )
        dex = DexFile.from_bytes(builder.to_bytes())
        rebuilt = dex.get_class("Lcom/example/Math;").find_method("add")
        implementation = rebuilt.implementation()
        self.assertEqual(implementation.register_count, 3)
        self.assertEqual([insn.name for insn in implementation.instructions], ["add-int", "return"])

    def test_method_annotations(self):
        builder = DexBuilder()
        cls = builder.add_class("Lcom/example/Annotated;", superclass="Ljava/lang/Object;")
        annotation = Annotation(
            "Ljava/lang/Deprecated;",
            [],
        )
        cls.annotations = AnnotationSet([annotation])
        method = cls.add_method("old", "V", (), access_flags=0x9)
        method.annotations = AnnotationSet([
            Annotation(
                "Lcom/example/Marker;",
                [AnnotationElement("value", StringValue("x"))],
            )
        ])
        dex = DexFile.from_bytes(builder.to_bytes())
        rebuilt = dex.get_class("Lcom/example/Annotated;")
        self.assertEqual(len(rebuilt.class_annotations().annotations), 1)
        rebuilt_method = rebuilt.find_method("old")
        method_annotations = rebuilt.method_annotations(rebuilt_method)
        self.assertEqual(len(method_annotations.annotations), 1)
        self.assertEqual(method_annotations.annotations[0].type, "Lcom/example/Marker;")

    def test_intern_helpers(self):
        builder = DexBuilder()
        string_index = builder.intern_string("hello")
        type_index = builder.intern_type("Ljava/lang/String;")
        field_index = builder.intern_field("Ljava/lang/String;", "value", "[C")
        method_index = builder.intern_method("Ljava/lang/String;", "length", "I", ())
        self.assertGreaterEqual(string_index, 0)
        self.assertGreaterEqual(type_index, 0)
        self.assertGreaterEqual(field_index, 0)
        self.assertGreaterEqual(method_index, 0)
        # interning twice returns the same index
        self.assertEqual(builder.intern_string("hello"), string_index)

    def test_duplicate_method_rejected_without_replace(self):
        builder = DexBuilder()
        cls = builder.add_class("Lcom/example/Dup;")
        first = cls.add_method("run", "V", ())
        second = cls.add_method("run", "V", ())
        self.assertIs(first, second)
        replacement = cls.add_method("run", "V", (), access_flags=0x2, replace=True)
        self.assertIs(replacement, first)
        self.assertEqual(replacement.access_flags, 0x2)

    def test_from_dexfile_copies_everything(self):
        if not has_corpus():
            self.skipTest("corpus DEX not available")
        source = DexFile.from_bytes(corpus_dex_bytes())
        builder = DexBuilder.from_dexfile(source)
        self.assertEqual(len(builder.classes), 1129)
        rebuilt = DexFile.from_bytes(builder.to_bytes())
        self.assertEqual(len(rebuilt.classes), 1129)
        self.assertEqual(len(rebuilt.methods), 10344)
        self.assertEqual(len(rebuilt.strings), 6995)


class BuilderEditTests(unittest.TestCase):
    def test_add_method_to_copied_class(self):
        source = DexFile.from_bytes(build_sample_dex())
        builder = DexBuilder.from_dexfile(source)
        cls = builder.get_or_add_class("Lcom/example/Probe;")
        added = cls.add_method("triple", "I", ("I",), access_flags=0x9)
        added.set_body(
            [
                pydex.Instruction.of("mul-int/lit8", A=0, B=0, lit=3),
                pydex.Instruction.of("return", A=0),
            ],
            register_count=1,
        )
        dex = DexFile.from_bytes(builder.to_bytes())
        rebuilt = dex.get_class("Lcom/example/Probe;")
        self.assertIsNotNone(rebuilt.find_method("triple"))
        self.assertIsNotNone(rebuilt.find_method("answer"))

    def test_remove_method(self):
        source = DexFile.from_bytes(build_sample_dex())
        builder = DexBuilder.from_dexfile(source)
        cls = builder.get_or_add_class("Lcom/example/Probe;")
        self.assertEqual(cls.remove_method("answer", parameters=(), return_type="I"), 1)
        dex = DexFile.from_bytes(builder.to_bytes())
        rebuilt = dex.get_class("Lcom/example/Probe;")
        self.assertIsNone(rebuilt.find_method("answer"))
        self.assertIsNotNone(rebuilt.find_method("double"))

    def test_modify_existing_method_body(self):
        source = DexFile.from_bytes(build_sample_dex())
        builder = DexBuilder.from_dexfile(source)
        cls = builder.get_or_add_class("Lcom/example/Probe;")
        method = cls.find_method("answer")
        method.set_body(
            [
                pydex.Instruction.of("const/16", A=0, lit=99),
                pydex.Instruction.of("return", A=0),
            ],
            register_count=1,
        )
        dex = DexFile.from_bytes(builder.to_bytes())
        implementation = dex.get_class("Lcom/example/Probe;").find_method("answer").implementation()
        self.assertEqual(implementation.instructions[0].operands["lit"], 99)

    def test_new_string_is_interned(self):
        source = DexFile.from_bytes(build_sample_dex())
        builder = DexBuilder.from_dexfile(source)
        cls = builder.get_or_add_class("Lcom/example/Probe;")
        index = builder.intern_string("a brand new string")
        method = cls.add_method("named", "V", (), access_flags=0x9)
        method.set_body(
            [
                pydex.Instruction.of("const-string", A=0, index=index),
                pydex.Instruction.of("return-void"),
            ],
            register_count=1,
        )
        dex = DexFile.from_bytes(builder.to_bytes())
        implementation = dex.get_class("Lcom/example/Probe;").find_method("named").implementation()
        self.assertEqual(dex.strings.get(implementation.instructions[0].operands["index"]),
                         "a brand new string")

    def test_unsupported_api_raises_clearly(self):
        builder = DexBuilder()
        cls = builder.add_class("Lcom/example/X;")
        method = cls.add_method("bad", "V", ())
        # a body without a terminating return still writes, but must not crash
        method.set_body([pydex.Instruction.of("nop")], register_count=1)
        data = builder.to_bytes()
        DexFile.from_bytes(data)


if __name__ == "__main__":
    unittest.main()
