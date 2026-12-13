"""Encoded values, annotations and debug info round trips."""
from __future__ import annotations

import unittest

from support import build_sample_dex, corpus_dex_bytes, has_corpus

import pydex
from pydex.debug import (
    EndLocal,
    EpilogueBegin,
    LineNumber,
    PrologueEnd,
    RestartLocal,
    SetSourceFile,
    StartLocal,
    encode_debug_info,
    parse_debug_info,
)
from pydex.dexfile import DexFile
from pydex.values import (
    ArrayValue,
    Annotation,
    AnnotationElement,
    AnnotationSet,
    AnnotationValue,
    EnumValue,
    FieldValue,
    MethodHandle,
    MethodHandleValue,
    MethodTypeValue,
    MethodValue,
    PrimitiveValue,
    StringValue,
    TypeValue,
)


def _build_with_annotation(annotation: Annotation) -> DexFile:
    builder = pydex.DexBuilder()
    cls = builder.add_class("Lcom/example/Values;", superclass="Ljava/lang/Object;")
    cls.annotations = AnnotationSet([annotation])
    return DexFile.from_bytes(builder.to_bytes())


class EncodedValueTests(unittest.TestCase):
    def _reparsed(self, annotation: Annotation) -> Annotation:
        dex = _build_with_annotation(annotation)
        rebuilt = dex.get_class("Lcom/example/Values;")
        annotations = rebuilt.class_annotations()
        self.assertIsNotNone(annotations)
        self.assertEqual(len(annotations.annotations), 1)
        return annotations.annotations[0]

    def test_primitives(self):
        cases = [
            PrimitiveValue.byte(-3),
            PrimitiveValue.short(-1000),
            PrimitiveValue.char(0x4E2D),
            PrimitiveValue.int(-123456),
            PrimitiveValue.long(1 << 40),
            PrimitiveValue.boolean(True),
            PrimitiveValue.boolean(False),
            PrimitiveValue.null(),
        ]
        for value in cases:
            with self.subTest(value=repr(value)):
                annotation = Annotation(
                    "Lcom/example/Ann;",
                    [AnnotationElement("value", value)],
                )
                rebuilt = self._reparsed(annotation)
                self.assertEqual(rebuilt.get("value"), value)

    def test_float_and_double(self):
        for value in (PrimitiveValue.float(1.5), PrimitiveValue.double(-2.25)):
            with self.subTest(value=repr(value)):
                rebuilt = self._reparsed(
                    Annotation("Lcom/example/Ann;", [AnnotationElement("value", value)])
                )
                self.assertEqual(rebuilt.get("value").value, value.value)

    def test_string_and_type(self):
        annotation = Annotation(
            "Lcom/example/Ann;",
            [
                AnnotationElement("name", StringValue("hello \u00e9\u4e2d")),
                AnnotationElement("type", TypeValue("Ljava/lang/String;")),
            ],
        )
        rebuilt = self._reparsed(annotation)
        self.assertEqual(rebuilt.get("name").value, "hello \u00e9\u4e2d")
        self.assertEqual(rebuilt.get("type").value, "Ljava/lang/String;")

    def test_array_value(self):
        annotation = Annotation(
            "Lcom/example/Ann;",
            [AnnotationElement("ints", ArrayValue([PrimitiveValue.int(1), PrimitiveValue.int(2), PrimitiveValue.int(3)]))],
        )
        rebuilt = self._reparsed(annotation)
        values = rebuilt.get("ints").values
        self.assertEqual([value.value for value in values], [1, 2, 3])

    def test_nested_annotation_value(self):
        inner = Annotation("Lcom/example/Inner;", [AnnotationElement("flag", PrimitiveValue.boolean(True))])
        annotation = Annotation(
            "Lcom/example/Ann;",
            [AnnotationElement("inner", AnnotationValue(inner))],
        )
        rebuilt = self._reparsed(annotation)
        self.assertEqual(rebuilt.get("inner").value.get("flag").value, True)

    def test_enum_field_and_method_values(self):
        builder = pydex.DexBuilder()
        builder.intern_type("Lcom/example/Enum;")
        enum_ref = pydex.FieldRef("Lcom/example/Enum;", "Lcom/example/Enum;", "A")
        builder.intern_field_ref(enum_ref)
        method_ref = pydex.MethodRef(
            "Ljava/lang/String;",
            pydex.Proto("I", "I", ()),
            "length",
        )
        builder.intern_method_ref(method_ref)
        cls = builder.add_class("Lcom/example/Values;", superclass="Ljava/lang/Object;")
        cls.annotations = AnnotationSet([
            Annotation(
                "Lcom/example/Ann;",
                [
                    AnnotationElement("enum", EnumValue(enum_ref)),
                    AnnotationElement("field", FieldValue(enum_ref)),
                    AnnotationElement("method", MethodValue(method_ref)),
                ],
            )
        ])
        dex = DexFile.from_bytes(builder.to_bytes())
        rebuilt = dex.get_class("Lcom/example/Values;").class_annotations().annotations[0]
        self.assertEqual(rebuilt.get("enum").value.descriptor, enum_ref.descriptor)
        self.assertEqual(rebuilt.get("field").value.descriptor, enum_ref.descriptor)
        self.assertEqual(rebuilt.get("method").value.descriptor, method_ref.descriptor)

    def test_method_type_and_handle_values(self):
        builder = pydex.DexBuilder()
        proto = pydex.Proto("I", "I", ())
        builder.intern_proto_object(proto)
        method_ref = pydex.MethodRef("Ljava/lang/String;", proto, "length")
        builder.intern_method_ref(method_ref)
        handle = MethodHandle(MethodHandle.INVOKE_STATIC, method=method_ref)
        builder.pools.method_handles.intern(handle)
        cls = builder.add_class("Lcom/example/Values;", superclass="Ljava/lang/Object;")
        cls.annotations = AnnotationSet([
            Annotation(
                "Lcom/example/Ann;",
                [
                    AnnotationElement("type", MethodTypeValue(proto)),
                    AnnotationElement("handle", MethodHandleValue(handle)),
                ],
            )
        ])
        dex = DexFile.from_bytes(builder.to_bytes())
        rebuilt = dex.get_class("Lcom/example/Values;").class_annotations().annotations[0]
        self.assertEqual(rebuilt.get("type").value.descriptor, "()I")
        self.assertEqual(rebuilt.get("handle").value.handle_type, 0x04)

    def test_annotation_visibility(self):
        for visibility in (0, 1, 2):
            with self.subTest(visibility=visibility):
                annotation = Annotation("Lcom/example/Ann;", [], visibility=visibility)
                rebuilt = self._reparsed(annotation)
                self.assertEqual(rebuilt.visibility, visibility)


class DebugInfoTests(unittest.TestCase):
    def test_roundtrip_synthetic(self):
        # constructor order follows dexlib2: LineNumber(line, address),
        # StartLocal(register, name, type, signature, address)
        items = [
            PrologueEnd(0),
            LineNumber(10, 0),
            StartLocal(0, "x", "I", None, 0),
            LineNumber(11, 2),
            EndLocal(0, 2),
            RestartLocal(0, 3),
            SetSourceFile("Foo.java", 3),
            LineNumber(12, 4),
            EpilogueBegin(4),
        ]
        info = pydex.DebugInfo(line_start=10, parameter_names=["x"], items=items)
        string_index = {"x": 1, "Foo.java": 2}.__getitem__
        type_index = {"I": 3}.__getitem__
        data = encode_debug_info(info, string_index, type_index, code_units=8)
        decoded, end = parse_debug_info(
            data,
            0,
            lambda idx: {1: "x", 2: "Foo.java"}[idx],
            lambda idx: "I",
        )
        self.assertEqual(end, len(data))
        self.assertEqual(decoded.line_start, 10)
        self.assertEqual(decoded.parameter_names, ["x"])
        self.assertEqual(len(decoded.items), len(items))
        self.assertEqual([type(item).__name__ for item in decoded.items],
                         [type(item).__name__ for item in items])
        self.assertEqual([item.address for item in decoded.items], [item.address for item in items])

    def test_reencoding_is_idempotent(self):
        items = [LineNumber(1, 0), LineNumber(1, 2), LineNumber(9, 4)]
        info = pydex.DebugInfo(line_start=1, items=items)
        string_index = {"x": 0}.__getitem__
        type_index = {"I": 0}.__getitem__
        first = encode_debug_info(info, string_index, type_index)
        decoded, _end = parse_debug_info(first, 0, lambda idx: "x", lambda idx: "I")
        second = encode_debug_info(decoded, string_index, type_index)
        self.assertEqual(first, second)

    def test_negative_address_delta_rejected(self):
        info = pydex.DebugInfo(items=[LineNumber(1, 4), LineNumber(2, 2)])
        with self.assertRaises(pydex.DexWriteError):
            encode_debug_info(info, lambda value: 0, lambda value: 0)

    def test_visible_items_stops_at_last_instruction(self):
        info = pydex.DebugInfo(items=[LineNumber(1, 0), LineNumber(2, 4), LineNumber(3, 8)])
        visible = info.visible_items(4)
        self.assertEqual([item.address for item in visible], [0, 4])
        self.assertEqual(len(info.items), 3)

    def test_corpus_debug_info_is_stable(self):
        if not has_corpus():
            self.skipTest("corpus DEX not available")
        dex = DexFile.from_bytes(corpus_dex_bytes())
        checked = 0
        identical = 0
        for class_def in dex.classes:
            for method in class_def.methods:
                implementation = method.implementation()
                if implementation is None or implementation.debug_info is None:
                    continue
                code_item = method.code_item()
                # slice exactly one debug_info_item: it is length prefixed only
                # implicitly, so the end offset comes from the parser
                _info, end = parse_debug_info(
                    dex.buffer.data, code_item.debug_info_off, dex.strings.get, dex.types.get
                )
                original = bytes(dex.buffer.data[code_item.debug_info_off:end])
                encoded = implementation.debug_info.to_bytes(
                    dex.strings.index_of, dex.types.index_of, implementation.code_units
                )
                decoded, _end = parse_debug_info(
                    encoded,
                    0,
                    dex.strings.get,
                    dex.types.get,
                )
                self.assertEqual(
                    [(type(item).__name__, item.address) for item in decoded.items],
                    [(type(item).__name__, item.address) for item in implementation.debug_info.items],
                    "debug items changed for %s" % method.ref.descriptor,
                )
                checked += 1
                if original == encoded:
                    identical += 1
                if checked >= 300:
                    break
            if checked >= 300:
                break
        self.assertGreater(checked, 100)
        # the encoder is a port of dexlib2's DebugWriter, so re-encoding a parsed
        # body reproduces the original bytes exactly
        self.assertEqual(identical, checked)


if __name__ == "__main__":
    unittest.main()
