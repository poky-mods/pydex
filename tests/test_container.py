"""DEX 041 (container format) tests.

Version 041 grows the header to 0x78 bytes, appends ``container_size`` and
``header_offset``, and makes every offset container relative.  These tests are
deliberately synthetic: they do not need the corpus, and they do not require a
real multi-file container (building one means rebasing every offset, which is a
linker job).
"""
from __future__ import annotations

import struct
import unittest

from support import build_sample_dex

import pydex
from pydex.container import DexContainer, is_dex_container, open_container
from pydex.errors import DexFormatError, DexParseError
from pydex.header import (
    DEX_CONTAINER_VERSION,
    HEADER_SIZE,
    HEADER_SIZE_V41,
    SUPPORTED_VERSIONS,
    DexHeader,
    header_size_for_version,
)


def build_empty_v41_header(
    container_size: int = HEADER_SIZE_V41,
    header_offset: int = 0,
) -> DexHeader:
    """A syntactically valid, empty version 041 header."""
    header = DexHeader()
    header.magic = b"dex\n041\x00"
    header.header_size = HEADER_SIZE_V41
    header.endian_tag = 0x12345678
    header.file_size = HEADER_SIZE_V41
    header.container_size = container_size
    header.header_offset = header_offset
    return header


class HeaderSizeTests(unittest.TestCase):
    def test_version_41_uses_the_big_header(self):
        self.assertEqual(header_size_for_version(35), HEADER_SIZE)
        self.assertEqual(header_size_for_version(40), HEADER_SIZE)
        self.assertEqual(header_size_for_version(41), HEADER_SIZE_V41)
        self.assertEqual(header_size_for_version(DEX_CONTAINER_VERSION), HEADER_SIZE_V41)

    def test_version_41_is_supported(self):
        self.assertIn(41, SUPPORTED_VERSIONS)

    def test_old_headers_keep_the_old_size(self):
        data = build_sample_dex()
        dex = pydex.DexFile.from_bytes(data)
        self.assertEqual(dex.header.version, 35)
        self.assertEqual(dex.header.header_size, HEADER_SIZE)
        self.assertFalse(dex.header.has_container)
        self.assertEqual(dex.header.container_size, len(data))
        self.assertEqual(dex.header.header_offset, 0)
        self.assertEqual(dex.header.offset_base, 0)


class HeaderSerialisationTests(unittest.TestCase):
    def test_container_fields_round_trip(self):
        header = build_empty_v41_header(container_size=0x1000, header_offset=0x800)
        data = header.to_bytes()

        self.assertEqual(len(data), HEADER_SIZE_V41)
        self.assertEqual(data[0:8], b"dex\n041\x00")
        # container_size and header_offset are the last two uint32 fields
        self.assertEqual(struct.unpack_from("<I", data, 112)[0], 0x1000)
        self.assertEqual(struct.unpack_from("<I", data, 116)[0], 0x800)

        container = bytearray(0x1000)
        container[0x800:0x800 + HEADER_SIZE_V41] = data
        parsed = DexHeader.from_bytes(bytes(container), 0x800)
        self.assertEqual(parsed.version, 41)
        self.assertTrue(parsed.has_container)
        self.assertEqual(parsed.header_size, HEADER_SIZE_V41)
        self.assertEqual(parsed.container_size, 0x1000)
        self.assertEqual(parsed.header_offset, 0x800)

    def test_header_offset_must_match_position(self):
        header = build_empty_v41_header(container_size=0x1000, header_offset=0x800)
        container = bytearray(0x1000)
        # Same header bytes, but written where header_offset does not claim it is
        container[0x400:0x400 + HEADER_SIZE_V41] = header.to_bytes()
        with self.assertRaises(DexFormatError):
            DexHeader.from_bytes(bytes(container), 0x400)

    def test_header_size_must_match_version(self):
        header = build_empty_v41_header()
        header.header_size = HEADER_SIZE
        with self.assertRaises(DexFormatError):
            DexHeader.from_bytes(header.to_bytes())

    def test_container_size_must_exceed_header_offset(self):
        header = build_empty_v41_header(container_size=0x10, header_offset=0x10)
        with self.assertRaises(DexFormatError):
            DexHeader.from_bytes(header.to_bytes())


class ContainerParsingTests(unittest.TestCase):
    def test_sniffing(self):
        self.assertTrue(is_dex_container(b"dex\n041\x00" + b"\x00" * 8))
        self.assertFalse(is_dex_container(b"dex\n040\x00" + b"\x00" * 8))
        self.assertFalse(is_dex_container(b"\x00" * 8))

    def test_single_entry_container(self):
        data = build_empty_v41_header().to_bytes()
        container = DexContainer.from_bytes(data, "empty.dex")

        self.assertTrue(container.is_container)
        self.assertEqual(container.version, 41)
        self.assertEqual(container.container_size, HEADER_SIZE_V41)
        self.assertEqual(len(container), 1)
        self.assertEqual(container[0].header.header_offset, 0)
        self.assertEqual([dex.header.file_size for dex in container], [HEADER_SIZE_V41])

    def test_pre_041_file_is_a_single_entry_container(self):
        data = build_sample_dex()
        container = open_container(data)

        self.assertFalse(container.is_container)
        self.assertEqual(len(container), 1)
        self.assertEqual(container.container_size, len(data))
        self.assertEqual(container[0].header.version, 35)

    def test_truncated_container_is_rejected(self):
        data = build_empty_v41_header(container_size=0x1000).to_bytes()
        with self.assertRaises(DexParseError):
            DexContainer.from_bytes(data)

    def test_summary_reports_logical_files(self):
        container = DexContainer.from_bytes(build_empty_v41_header().to_bytes())
        summary = container.summary()
        self.assertTrue(summary["is_container"])
        self.assertEqual(summary["version"], 41)
        self.assertEqual(len(summary["files"]), 1)
        self.assertEqual(summary["files"][0]["header_offset"], 0)


if __name__ == "__main__":
    unittest.main()
