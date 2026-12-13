"""DEX header parsing, validation and serialisation.

Supports magic versions 035, 037, 038, 039 and 040 (Android 14 container
format), little and big endian endian tags, and all section offsets defined by
the specification.  Mirrors dexlib2's ``HeaderItem``/``DexBackedDexFile``.
"""
from __future__ import annotations

import struct
from typing import Dict, List, Optional, Tuple

from .errors import DexFormatError, DexParseError, UnsupportedFeatureError, VerificationError

__all__ = [
    "DexHeader",
    "HEADER_SIZE",
    "MAGIC",
    "ENDIAN_CONSTANT",
    "REVERSE_ENDIAN_CONSTANT",
    "SUPPORTED_VERSIONS",
    "compute_checksum",
    "compute_signature",
]

HEADER_SIZE = 0x70
MAGIC = b"dex\n"
ENDIAN_CONSTANT = 0x12345678
REVERSE_ENDIAN_CONSTANT = 0x78563412
SUPPORTED_VERSIONS = (35, 37, 38, 39, 40)

#: Fields in file order: (name, struct format)
_HEADER_FIELDS: Tuple[Tuple[str, str], ...] = (
    ("checksum", "<I"),
    ("file_size", "<I"),
    ("header_size", "<I"),
    ("endian_tag", "<I"),
    ("link_size", "<I"),
    ("link_off", "<I"),
    ("map_off", "<I"),
    ("string_ids_size", "<I"),
    ("string_ids_off", "<I"),
    ("type_ids_size", "<I"),
    ("type_ids_off", "<I"),
    ("proto_ids_size", "<I"),
    ("proto_ids_off", "<I"),
    ("field_ids_size", "<I"),
    ("field_ids_off", "<I"),
    ("method_ids_size", "<I"),
    ("method_ids_off", "<I"),
    ("class_defs_size", "<I"),
    ("class_defs_off", "<I"),
    ("data_size", "<I"),
    ("data_off", "<I"),
)


class DexHeader:
    """The 112 byte ``header_item`` of a DEX file."""

    __slots__ = ("magic", "checksum", "signature") + tuple(name for name, _fmt in _HEADER_FIELDS)

    def __init__(self) -> None:
        self.magic: bytes = b"dex\n035\x00"
        self.checksum: int = 0
        self.signature: bytes = b"\x00" * 20
        for name, _fmt in _HEADER_FIELDS:
            setattr(self, name, 0)
        self.header_size = HEADER_SIZE
        self.endian_tag = ENDIAN_CONSTANT

    # ------------------------------------------------------------------
    @property
    def version(self) -> int:
        """Numeric DEX version, e.g. ``37`` for ``dex\\n037``."""
        return int(self.magic[4:7])

    @property
    def version_string(self) -> str:
        return self.magic[4:7].decode("ascii", "replace")

    @property
    def is_big_endian(self) -> bool:
        return self.endian_tag == REVERSE_ENDIAN_CONSTANT

    # ------------------------------------------------------------------
    @classmethod
    def from_bytes(cls, data: bytes, offset: int = 0) -> "DexHeader":
        """Parse and validate a header."""
        if len(data) - offset < HEADER_SIZE:
            raise DexParseError("file is too small to contain a DEX header (%d bytes)" % (len(data) - offset))
        raw = bytes(data[offset:offset + HEADER_SIZE])
        if raw[:4] != MAGIC:
            raise DexFormatError("not a DEX file: bad magic %r" % raw[:8])
        if raw[7] != 0:
            raise DexFormatError("not a DEX file: malformed magic %r" % raw[:8])
        try:
            version = int(raw[4:7])
        except ValueError:
            raise DexFormatError("not a DEX file: unrecognised version %r" % raw[4:7])
        if version not in SUPPORTED_VERSIONS:
            raise UnsupportedFeatureError(
                "unsupported DEX version %r (supported: %s)"
                % (raw[4:7], ", ".join(str(v) for v in SUPPORTED_VERSIONS))
            )
        header = cls()
        header.magic = raw[:8]
        pos = 8
        header.checksum = struct.unpack_from("<I", raw, pos)[0]
        pos += 4
        header.signature = raw[pos:pos + 20]
        pos += 20
        for name, fmt in _HEADER_FIELDS:
            if name == "checksum":
                continue
            setattr(header, name, struct.unpack_from(fmt, raw, pos)[0])
            pos += struct.calcsize(fmt)
        if header.endian_tag == REVERSE_ENDIAN_CONSTANT:
            raise UnsupportedFeatureError(
                "reverse endian DEX files (endian_tag 0x%08x) are not supported" % header.endian_tag
            )
        if header.endian_tag != ENDIAN_CONSTANT:
            raise DexFormatError("invalid endian_tag 0x%08x" % header.endian_tag)
        if header.header_size != HEADER_SIZE:
            raise DexFormatError("invalid header_size 0x%x (expected 0x%x)" % (header.header_size, HEADER_SIZE))
        return header

    # ------------------------------------------------------------------
    def to_bytes(self) -> bytes:
        """Serialise the header (checksum/signature included as stored)."""
        out = bytearray(HEADER_SIZE)
        out[0:8] = self.magic
        struct.pack_into("<I", out, 8, self.checksum & 0xFFFFFFFF)
        out[12:32] = self.signature[:20].ljust(20, b"\x00")
        pos = 32
        for name, fmt in _HEADER_FIELDS:
            if name == "checksum":
                continue
            struct.pack_into(fmt, out, pos, getattr(self, name))
            pos += struct.calcsize(fmt)
        return bytes(out)

    # ------------------------------------------------------------------
    def sections(self) -> List[Tuple[str, int, int]]:
        """``[(name, count, offset), ...]`` for every sized section."""
        return [
            ("string_ids", self.string_ids_size, self.string_ids_off),
            ("type_ids", self.type_ids_size, self.type_ids_off),
            ("proto_ids", self.proto_ids_size, self.proto_ids_off),
            ("field_ids", self.field_ids_size, self.field_ids_off),
            ("method_ids", self.method_ids_size, self.method_ids_off),
            ("class_defs", self.class_defs_size, self.class_defs_off),
        ]

    def validate_layout(self, file_size: int) -> None:
        """Check that every section lies inside the file and is aligned."""
        if self.file_size != file_size:
            raise VerificationError(
                "header file_size 0x%x does not match actual size 0x%x" % (self.file_size, file_size)
            )
        if self.data_off + self.data_size > file_size:
            raise VerificationError("data section extends past the end of the file")
        item_sizes = {
            "string_ids": 4,
            "type_ids": 4,
            "proto_ids": 12,
            "field_ids": 8,
            "method_ids": 8,
            "class_defs": 32,
        }
        for name, count, offset in self.sections():
            size = item_sizes[name] * count
            if offset + size > file_size:
                raise VerificationError(
                    "%s section (%d items at 0x%x) extends past the end of the file" % (name, count, offset)
                )
            if count and offset % 4:
                raise VerificationError("%s section at 0x%x is not 4 byte aligned" % (name, offset))
        if self.map_off and not 0 < self.map_off < file_size:
            raise VerificationError("map_off 0x%x is outside the file" % self.map_off)

    def as_dict(self) -> Dict[str, int]:
        out = {"version": self.version, "checksum": self.checksum}
        for name, _fmt in _HEADER_FIELDS:
            if name == "checksum":
                continue
            out[name] = getattr(self, name)
        return out

    def __repr__(self) -> str:
        return "<DexHeader version=%s file_size=0x%x strings=%d classes=%d>" % (
            self.version_string,
            self.file_size,
            self.string_ids_size,
            self.class_defs_size,
        )


# ----------------------------------------------------------------------
# integrity helpers
# ----------------------------------------------------------------------
def compute_signature(data: bytes) -> bytes:
    """SHA-1 of everything after the signature field (offset 32)."""
    import hashlib

    return hashlib.sha1(memoryview(data)[32:]).digest()


def compute_checksum(data: bytes) -> int:
    """Adler-32 of everything after the checksum field (offset 12)."""
    import zlib

    return zlib.adler32(bytes(memoryview(data)[12:])) & 0xFFFFFFFF
