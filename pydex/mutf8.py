"""Modified UTF-8 (MUTF-8) support.

DEX string data is stored as MUTF-8: like CESU-8 it encodes UTF-16 code units
individually (so characters outside the BMP become two 3-byte sequences) and
NUL is encoded as ``0xC0 0x80`` so that strings never contain a 0x00 byte.

The implementation converts through UTF-16 code units, which means *every*
valid MUTF-8 string - including strings with unpaired surrogates, which do
occur in real-world DEX files - round-trips byte-for-byte.
"""
from __future__ import annotations

from .errors import DexParseError

__all__ = [
    "decode_mutf8",
    "encode_mutf8",
    "decode_utf16_size",
    "mutf8_length",
    "read_mutf8",
]


def decode_utf16_size(data: bytes, offset: int = 0, limit: int = -1) -> int:
    """Return the UTF-16 code unit count of the MUTF-8 string at ``offset``.

    This is the ``utf16_size`` stored in front of each string_data_item.
    """
    from .leb128 import read_uleb128

    size, _ = read_uleb128(data, offset, limit)
    return size


def read_mutf8(data: bytes, offset: int = 0, limit: int = -1):
    """Read a NUL terminated MUTF-8 string starting at ``offset``.

    :return: ``(string, next_offset)`` where ``next_offset`` points just past
        the terminating zero byte.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        data = data.data
    if limit < 0:
        limit = len(data)
    end = offset
    while end < limit and data[end] != 0:
        end += 1
    if end >= limit:
        raise DexParseError("unterminated MUTF-8 string at offset 0x%x" % offset)
    return decode_mutf8(data[offset:end], offset), end + 1


def decode_mutf8(raw: bytes, base_offset: int = 0) -> str:
    """Decode MUTF-8 bytes into a Python string.

    Unpaired surrogates are preserved (Python strings allow them), matching
    how the JVM represents such strings.
    """
    units = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        byte = raw[i]
        if byte < 0x80:
            if byte == 0:
                raise DexParseError("unexpected NUL inside MUTF-8 string at offset 0x%x" % (base_offset + i))
            units.append(byte)
            units.append(0)
            i += 1
        elif (byte & 0xE0) == 0xC0:
            if i + 1 >= n:
                raise DexParseError("truncated 2-byte MUTF-8 sequence at offset 0x%x" % (base_offset + i))
            b2 = raw[i + 1]
            if (b2 & 0xC0) != 0x80:
                raise DexParseError("invalid MUTF-8 continuation byte at offset 0x%x" % (base_offset + i + 1))
            value = ((byte & 0x1F) << 6) | (b2 & 0x3F)
            units.append(value & 0xFF)
            units.append((value >> 8) & 0xFF)
            i += 2
        elif (byte & 0xF0) == 0xE0:
            if i + 2 >= n:
                raise DexParseError("truncated 3-byte MUTF-8 sequence at offset 0x%x" % (base_offset + i))
            b2, b3 = raw[i + 1], raw[i + 2]
            if (b2 & 0xC0) != 0x80 or (b3 & 0xC0) != 0x80:
                raise DexParseError("invalid MUTF-8 continuation byte at offset 0x%x" % (base_offset + i))
            value = ((byte & 0x0F) << 12) | ((b2 & 0x3F) << 6) | (b3 & 0x3F)
            units.append(value & 0xFF)
            units.append((value >> 8) & 0xFF)
            i += 3
        else:
            raise DexParseError("invalid MUTF-8 lead byte 0x%02x at offset 0x%x" % (byte, base_offset + i))
    try:
        return units.decode("utf-16-le", "surrogatepass")
    except UnicodeDecodeError as exc:  # pragma: no cover - defensive
        raise DexParseError("invalid UTF-16 sequence in MUTF-8 string: %s" % exc)


def encode_mutf8(text: str) -> bytes:
    """Encode a Python string as MUTF-8 (NUL becomes ``0xC0 0x80``)."""
    try:
        units = text.encode("utf-16-le", "surrogatepass")
    except UnicodeEncodeError as exc:  # pragma: no cover - defensive
        raise ValueError("string is not encodable as UTF-16: %s" % exc)
    out = bytearray()
    for i in range(0, len(units), 2):
        value = units[i] | (units[i + 1] << 8)
        if value != 0 and value < 0x80:
            out.append(value)
        elif value < 0x800:
            out.append(0xC0 | (value >> 6))
            out.append(0x80 | (value & 0x3F))
        else:
            out.append(0xE0 | (value >> 12))
            out.append(0x80 | ((value >> 6) & 0x3F))
            out.append(0x80 | (value & 0x3F))
    return bytes(out)


def mutf8_length(text: str) -> int:
    """Length of the MUTF-8 encoding of ``text`` in bytes."""
    return len(encode_mutf8(text))
