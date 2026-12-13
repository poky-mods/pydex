"""DEX header parsing, validation and serialisation.

Supports magic versions 035, 037, 038, 039, 040 and 041 (the Android 16
container format), little and big endian endian tags, and all section offsets
defined by the specification.  Mirrors dexlib2's
``HeaderItem``/``DexBackedDexFile``.

Version 041 ("container format") differs from earlier versions in four ways:

* the header grows to ``0x78`` bytes - ``container_size`` and ``header_offset``
  are appended after ``data_size``/``data_off``;
* ``file_size`` is the distance from this header to the next header (or to the
  end of the container), not the size of the physical file;
* every offset is relative to the start of the *physical file* (the container),
  so several logical DEX files can share string/data payloads;
* ``data_size`` and ``data_off`` are unused and written as zero.

:class:`~pydex.container.DexContainer` iterates the logical files.
"""
from __future__ import annotations

import struct
from typing import Dict, List, Optional, Tuple

from .errors import DexFormatError, DexParseError, UnsupportedFeatureError, VerificationError

__all__ = [
    "DexHeader",
    "HEADER_SIZE",
    "HEADER_SIZE_V41",
    "DEX_CONTAINER_VERSION",
    "MAGIC",
    "ENDIAN_CONSTANT",
    "REVERSE_ENDIAN_CONSTANT",
    "SUPPORTED_VERSIONS",
    "header_size_for_version",
    "compute_checksum",
    "compute_signature",
]

HEADER_SIZE = 0x70
#: Size of a version 041 (container) header: ``header_item`` + two uint32 fields.
HEADER_SIZE_V41 = 0x78
#: First DEX version that uses the container format.
DEX_CONTAINER_VERSION = 41
MAGIC = b"dex\n"
ENDIAN_CONSTANT = 0x12345678
REVERSE_ENDIAN_CONSTANT = 0x78563412
SUPPORTED_VERSIONS = (35, 37, 38, 39, 40, 41)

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

#: Fields appended by version 041: (name, struct format)
_CONTAINER_FIELDS: Tuple[Tuple[str, str], ...] = (
    ("container_size", "<I"),
    ("header_offset", "<I"),
)


def header_size_for_version(version: int) -> int:
    """Return the ``header_size`` mandated by ``version``."""
    return HEADER_SIZE_V41 if version >= DEX_CONTAINER_VERSION else HEADER_SIZE


class DexHeader:
    """The ``header_item`` of a DEX file."""

    # ``header_size`` (a field) and ``checksum`` appear in _HEADER_FIELDS too,
    # so the slot list is de-duplicated.
    __slots__ = tuple(
        dict.fromkeys(
            ("magic", "checksum", "signature")
            + tuple(name for name, _fmt in _HEADER_FIELDS)
            + tuple(name for name, _fmt in _CONTAINER_FIELDS)
        )
    )

    def __init__(self) -> None:
        self.magic: bytes = b"dex\n035\x00"
        self.checksum: int = 0
        self.signature: bytes = b"\x00" * 20
        for name, _fmt in _HEADER_FIELDS:
            setattr(self, name, 0)
        for name, _fmt in _CONTAINER_FIELDS:
            setattr(self, name, 0)
        self.header_size = HEADER_SIZE
        self.endian_tag = ENDIAN_CONSTANT

    # ------------------------------------------------------------------
    @property
    def version(self) -> int:
        """Numeric DEX version, e.g. ``41`` for ``dex\\n041``."""
        return int(self.magic[4:7])

    @property
    def version_string(self) -> str:
        return self.magic[4:7].decode("ascii", "replace")

    @property
    def is_big_endian(self) -> bool:
        return self.endian_tag == REVERSE_ENDIAN_CONSTANT

    @property
    def has_container(self) -> bool:
        """True for version 041+ headers (container format)."""
        return self.version >= DEX_CONTAINER_VERSION

    @property
    def expected_header_size(self) -> int:
        return header_size_for_version(self.version)

    @property
    def logical_size(self) -> int:
        """Bytes covered by this logical file (``container_size`` for <= 040)."""
        return self.container_size if self.has_container else self.file_size

    @property
    def offset_base(self) -> int:
        """Offset that relative offsets are measured from (0 before version 41)."""
        return self.header_offset if self.has_container else 0

    def logical_range(self) -> Tuple[int, int]:
        """``(start, end)`` of this logical file inside the container."""
        base = self.offset_base
        return base, base + self.logical_size

    # ------------------------------------------------------------------
    @classmethod
    def from_bytes(cls, data: bytes, offset: int = 0, container_base: int = 0) -> "DexHeader":
        """Parse and validate a header.

        :param offset: position of the header inside ``data``.
        :param container_base: position of the container start inside ``data``;
            version 041 offsets are relative to it, so ``header_offset`` must
            equal ``offset - container_base``.
        """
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
        expected = header_size_for_version(version)
        if len(data) - offset < expected:
            raise DexParseError(
                "DEX %03d header needs %d bytes, only %d available"
                % (version, expected, len(data) - offset)
            )
        raw = bytes(data[offset:offset + expected])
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
        if version >= DEX_CONTAINER_VERSION:
            for name, fmt in _CONTAINER_FIELDS:
                setattr(header, name, struct.unpack_from(fmt, raw, pos)[0])
                pos += struct.calcsize(fmt)
        else:
            header.container_size = header.file_size
            header.header_offset = 0
        if header.endian_tag == REVERSE_ENDIAN_CONSTANT:
            raise UnsupportedFeatureError(
                "reverse endian DEX files (endian_tag 0x%08x) are not supported" % header.endian_tag
            )
        if header.endian_tag != ENDIAN_CONSTANT:
            raise DexFormatError("invalid endian_tag 0x%08x" % header.endian_tag)
        if header.header_size != expected:
            raise DexFormatError(
                "invalid header_size 0x%x for DEX %03d (expected 0x%x)"
                % (header.header_size, version, expected)
            )
        if version >= DEX_CONTAINER_VERSION:
            if header.file_size < header.header_size:
                raise DexFormatError(
                    "invalid file_size 0x%x (a DEX %03d header needs 0x%x bytes)"
                    % (header.file_size, version, header.header_size)
                )
            if header.container_size <= header.header_offset:
                raise DexFormatError(
                    "DEX container is too small: container_size=0x%x header_offset=0x%x"
                    % (header.container_size, header.header_offset)
                )
            expected_header_offset = offset - container_base
            if header.header_offset != expected_header_offset:
                raise DexFormatError(
                    "header_offset 0x%x does not match the header position 0x%x in the container"
                    % (header.header_offset, expected_header_offset)
                )
        return header

    # ------------------------------------------------------------------
    def to_bytes(self) -> bytes:
        """Serialise the header (checksum/signature included as stored)."""
        size = header_size_for_version(self.version)
        out = bytearray(size)
        out[0:8] = self.magic
        struct.pack_into("<I", out, 8, self.checksum & 0xFFFFFFFF)
        out[12:32] = self.signature[:20].ljust(20, b"\x00")
        pos = 32
        for name, fmt in _HEADER_FIELDS:
            if name == "checksum":
                continue
            struct.pack_into(fmt, out, pos, getattr(self, name))
            pos += struct.calcsize(fmt)
        if self.has_container:
            for name, fmt in _CONTAINER_FIELDS:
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

    def index_section_end(self) -> int:
        """End offset of the fixed size id sections.

        For pre-041 files this normally equals ``data_off``; version 041 has no
        ``data_off``, so the end has to be derived from the sections.
        """
        base = self.offset_base
        end = base + self.header_size
        item_sizes = {
            "string_ids": 4,
            "type_ids": 4,
            "proto_ids": 12,
            "field_ids": 8,
            "method_ids": 8,
            "class_defs": 32,
        }
        for name, count, offset in self.sections():
            if count:
                end = max(end, offset + item_sizes[name] * count)
        return end

    def validate_layout(self, file_size: int, container_size: Optional[int] = None) -> None:
        """Check that every section lies inside the file/container and is aligned.

        :param file_size: physical size of the buffer the header was parsed from.
        :param container_size: optional expected container size (version 041);
            defaults to the value stored in the header.
        """
        if self.has_container:
            self._validate_container_layout(file_size, container_size)
            return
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

    def _validate_container_layout(self, physical_size: int, container_size: Optional[int]) -> None:
        """Version 041 rules (see the ``G4``/``G5``/``G7``/``G9`` constraints)."""
        container = self.container_size if container_size is None else container_size
        if container != self.container_size:
            raise VerificationError(
                "container_size 0x%x does not match the actual container size 0x%x"
                % (self.container_size, container)
            )
        if container > physical_size:
            raise VerificationError(
                "container is truncated: header expects 0x%x bytes, only 0x%x present"
                % (container, physical_size)
            )
        if self.header_offset >= container:
            raise VerificationError(
                "header_offset 0x%x is outside the container (0x%x bytes)"
                % (self.header_offset, container)
            )
        if self.file_size < self.header_size:
            raise VerificationError(
                "file_size 0x%x is smaller than the %d byte header"
                % (self.file_size, self.header_size)
            )
        end = self.header_offset + self.file_size
        if end > container:
            raise VerificationError(
                "logical file 0x%x-0x%x extends past the container (0x%x bytes)"
                % (self.header_offset, end, container)
            )
        if end < container and self.file_size % 4:
            raise VerificationError(
                "file_size 0x%x must be 4 byte aligned when another header follows" % self.file_size
            )

        # Section payloads must live inside the container and must not overwrite
        # this header.  A container is allowed to share string/data payloads
        # between logical files, so sections of one file may legally follow
        # (or be followed by) those of another.
        first = self.header_offset + self.header_size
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
            if not count:
                continue
            if offset % 4:
                raise VerificationError("%s section at 0x%x is not 4 byte aligned" % (name, offset))
            if offset < first and offset + size > self.header_offset:
                raise VerificationError(
                    "%s section at 0x%x overlaps the header (0x%x-0x%x)"
                    % (name, offset, self.header_offset, first)
                )
            if offset + size > container:
                raise VerificationError(
                    "%s section (%d items at 0x%x) extends past the container (0x%x bytes)"
                    % (name, count, offset, container)
                )

        # ``data_size``/``data_off`` are unused from version 041 on, but if a
        # producer still fills them in they must at least be consistent.
        if bool(self.data_off) != bool(self.data_size):
            raise VerificationError(
                "data_size 0x%x and data_off 0x%x must be both zero or both non-zero"
                % (self.data_size, self.data_off)
            )
        if self.data_off and self.data_off + self.data_size > container:
            raise VerificationError("data section 0x%x-0x%x is outside the container"
                                    % (self.data_off, self.data_off + self.data_size))

        if self.map_off and (self.map_off < self.header_offset or self.map_off + 4 > container):
            raise VerificationError("map_off 0x%x is outside the container" % self.map_off)

    def as_dict(self) -> Dict[str, int]:
        out = {"version": self.version, "checksum": self.checksum}
        for name, _fmt in _HEADER_FIELDS:
            if name == "checksum":
                continue
            out[name] = getattr(self, name)
        if self.has_container:
            for name, _fmt in _CONTAINER_FIELDS:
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
