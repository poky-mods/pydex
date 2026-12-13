"""Tests for the low level primitives: LEB128, MUTF-8 and descriptors."""
from __future__ import annotations

import unittest

from support import PROJECT_ROOT  # noqa: F401  (adds the project to sys.path)

from pydex.descriptors import (
    build_shorty,
    descriptor_to_java,
    is_wide,
    java_to_descriptor,
    parameter_register_count,
    register_size,
    shorty_char,
    split_field_descriptor,
)
from pydex.leb128 import (
    Leb128Writer,
    encode_sleb128,
    encode_uleb128,
    read_sleb128,
    read_uleb128,
    sleb128_size,
    uleb128_size,
)
from pydex.mutf8 import decode_mutf8, encode_mutf8, mutf8_length, read_mutf8


class Leb128Tests(unittest.TestCase):
    def test_uleb128_roundtrip_boundaries(self):
        values = [
            0, 1, 7, 0x7F, 0x80, 0x81, 0xFF, 0x3FFF, 0x4000, 0x1FFFFF,
            0x200000, 0xFFFFFFF, 0xFFFFFFFF,
        ]
        for value in values:
            with self.subTest(value=value):
                encoded = encode_uleb128(value)
                self.assertEqual(len(encoded), uleb128_size(value))
                decoded, end = read_uleb128(encoded, 0)
                self.assertEqual(decoded, value)
                self.assertEqual(end, len(encoded))

    def test_sleb128_roundtrip_boundaries(self):
        values = [
            0, 1, -1, 63, 64, -64, -65, 127, -128, 0x3FFF, -0x4000,
            0x7FFFFFFF, -0x80000000,
        ]
        for value in values:
            with self.subTest(value=value):
                encoded = encode_sleb128(value)
                self.assertEqual(len(encoded), sleb128_size(value))
                decoded, end = read_sleb128(encoded, 0)
                self.assertEqual(decoded, value)
                self.assertEqual(end, len(encoded))

    def test_read_returns_next_offset(self):
        data = encode_uleb128(300) + encode_uleb128(5)
        first, offset = read_uleb128(data, 0)
        second, end = read_uleb128(data, offset)
        self.assertEqual((first, second, end), (300, 5, len(data)))

    def test_writers_accumulate(self):
        writer = Leb128Writer()
        writer.write_uleb128(1)
        writer.write_uleb128(0x80)
        self.assertEqual(writer.tobytes(), encode_uleb128(1) + encode_uleb128(0x80))

        signed = Leb128Writer()
        signed.write_sleb128(-1)
        signed.write_sleb128(63)
        self.assertEqual(signed.tobytes(), encode_sleb128(-1) + encode_sleb128(63))
        self.assertEqual(signed.tell(), len(signed.tobytes()))

    def test_truncated_sequence_raises(self):
        from pydex.errors import DexParseError

        with self.assertRaises(DexParseError):
            read_uleb128(b"\x80", 0)
        with self.assertRaises(DexParseError):
            read_sleb128(b"\x80", 0)

    def test_out_of_range_value_rejected(self):
        with self.assertRaises(ValueError):
            encode_uleb128(1 << 32)
        with self.assertRaises(ValueError):
            encode_uleb128(-1)
        with self.assertRaises(ValueError):
            encode_sleb128(1 << 31)
        with self.assertRaises(ValueError):
            encode_sleb128(-(1 << 31) - 1)


class Mutf8Tests(unittest.TestCase):
    def test_ascii_roundtrip(self):
        for text in ("", "a", "hello world", "Lcom/example/Foo;"):
            with self.subTest(text=text):
                self.assertEqual(decode_mutf8(encode_mutf8(text)), text)

    def test_nul_is_encoded_as_two_bytes(self):
        # MUTF-8 never contains a raw 0x00 byte: NUL is C0 80.
        self.assertEqual(encode_mutf8("\x00"), b"\xc0\x80")
        self.assertEqual(decode_mutf8(b"\xc0\x80"), "\x00")

    def test_non_bmp_uses_surrogate_pairs(self):
        text = "\U0001F600"  # U+1F600, outside the BMP
        encoded = encode_mutf8(text)
        self.assertEqual(len(encoded), 6)  # two 3-byte surrogate encodings
        self.assertEqual(decode_mutf8(encoded), text)

    def test_lone_surrogates_roundtrip(self):
        for text in ("\ud800", "\udfff", "a\ud83d"):
            with self.subTest(text=repr(text)):
                self.assertEqual(decode_mutf8(encode_mutf8(text)), text)

    def test_read_reports_next_offset(self):
        data = encode_mutf8("ab") + b"\x00" + encode_mutf8("cd") + b"\x00"
        text, offset = read_mutf8(data, 0)
        self.assertEqual((text, offset), ("ab", 3))
        text2, end = read_mutf8(data, offset)
        self.assertEqual((text2, end), ("cd", len(data)))

    def test_read_requires_terminator(self):
        from pydex.errors import DexParseError

        with self.assertRaises(DexParseError):
            read_mutf8(encode_mutf8("no terminator"), 0)

    def test_mutf8_length_matches_encoding(self):
        for text in ("abc", "\u00e9", "\u4e2d\u6587", "\U0001F600"):
            with self.subTest(text=text):
                self.assertEqual(mutf8_length(text), len(encode_mutf8(text)))

    def test_invalid_sequence_raises(self):
        from pydex.errors import DexParseError

        with self.assertRaises(DexParseError):
            decode_mutf8(b"\xff")
        with self.assertRaises(DexParseError):
            decode_mutf8(b"\xc3")  # truncated two byte sequence


class DescriptorTests(unittest.TestCase):
    def test_wide_types(self):
        self.assertTrue(is_wide("J"))
        self.assertTrue(is_wide("D"))
        self.assertFalse(is_wide("I"))
        self.assertFalse(is_wide("Ljava/lang/String;"))

    def test_register_size(self):
        self.assertEqual(register_size("J"), 2)
        self.assertEqual(register_size("D"), 2)
        self.assertEqual(register_size("I"), 1)
        self.assertEqual(register_size("[J"), 1)
        self.assertEqual(register_size("Ljava/lang/Object;"), 1)

    def test_parameter_register_count(self):
        self.assertEqual(parameter_register_count(()), 0)
        self.assertEqual(parameter_register_count(("I",)), 1)
        self.assertEqual(parameter_register_count(("J", "I")), 3)

    def test_shorty(self):
        self.assertEqual(shorty_char("I"), "I")
        self.assertEqual(shorty_char("Ljava/lang/String;"), "L")
        self.assertEqual(shorty_char("[I"), "L")
        self.assertEqual(build_shorty("V", ("I", "J", "Ljava/lang/String;")), "VIJL")

    def test_descriptor_to_java(self):
        self.assertEqual(descriptor_to_java("I"), "int")
        self.assertEqual(descriptor_to_java("[I"), "int[]")
        self.assertEqual(descriptor_to_java("Ljava/lang/String;"), "java.lang.String")
        self.assertEqual(descriptor_to_java("[[Ljava/lang/Object;"), "java.lang.Object[][]")

    def test_java_to_descriptor(self):
        self.assertEqual(java_to_descriptor("int"), "I")
        self.assertEqual(java_to_descriptor("java.lang.String"), "Ljava/lang/String;")
        self.assertEqual(java_to_descriptor("java.lang.String[]"), "[Ljava/lang/String;")

    def test_split_field_descriptor(self):
        self.assertEqual(split_field_descriptor("Ljava/lang/String;.value"), ("Ljava/lang/String;", "value"))
        self.assertEqual(split_field_descriptor("value"), ("", "value"))


if __name__ == "__main__":
    unittest.main()
