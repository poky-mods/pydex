"""LEB128 (Little Endian Base 128) encoding/decoding, as used by the DEX format.

Pure stdlib implementation with strict bounds checking; mirrors
``com.android.tools.smali.dexlib2.util.Leb128Utils`` / ``DexDataReader``.
"""
from __future__ import annotations

from .errors import DexParseError

__all__ = [
    "read_uleb128",
    "read_sleb128",
    "encode_uleb128",
    "encode_sleb128",
    "uleb128_size",
    "sleb128_size",
    "MAX_ULEB128_BYTES",
]

MAX_ULEB128_BYTES = 5


def _coerce(data):
    """Accept bytes-like buffers or :class:`pydex.reader.DexBuffer` wrappers."""
    if isinstance(data, (bytes, bytearray, memoryview)):
        return data
    inner = getattr(data, "data", None)
    if inner is None:
        raise TypeError("expected a bytes-like object or DexBuffer, got %r" % type(data).__name__)
    return inner


def read_uleb128(data: bytes, offset: int = 0, limit: int = -1):
    """Decode an unsigned LEB128 value.

    :param data: buffer (or :class:`pydex.reader.DexBuffer`) holding the value
    :param offset: index of the first byte
    :param limit: exclusive end of the readable region (defaults to ``len(data)``)
    :return: ``(value, next_offset)``
    :raises DexParseError: on truncation or an over-long encoding
    """
    data = _coerce(data)
    if limit < 0:
        limit = len(data)
    result = 0
    shift = 0
    pos = offset
    for _ in range(MAX_ULEB128_BYTES):
        if pos >= limit:
            raise DexParseError("truncated uleb128 at offset 0x%x" % offset)
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result & 0xFFFFFFFF, pos
        shift += 7
    raise DexParseError("uleb128 value longer than 5 bytes at offset 0x%x" % offset)


def read_sleb128(data: bytes, offset: int = 0, limit: int = -1):
    """Decode a signed LEB128 value.

    :return: ``(value, next_offset)``
    """
    data = _coerce(data)
    if limit < 0:
        limit = len(data)
    result = 0
    shift = 0
    pos = offset
    byte = 0
    for _ in range(MAX_ULEB128_BYTES):
        if pos >= limit:
            raise DexParseError("truncated sleb128 at offset 0x%x" % offset)
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            if byte & 0x40:
                result -= 1 << shift
            return result, pos
    raise DexParseError("sleb128 value longer than 5 bytes at offset 0x%x" % offset)


def encode_uleb128(value: int) -> bytes:
    """Encode ``value`` as unsigned LEB128 (32 bit unsigned range)."""
    if value < 0:
        raise ValueError("uleb128 cannot encode negative value %d" % value)
    if value > 0xFFFFFFFF:
        raise ValueError("uleb128 value %d does not fit in 32 bits" % value)
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def encode_sleb128(value: int) -> bytes:
    """Encode ``value`` as signed LEB128 (32 bit signed range)."""
    if value < -0x80000000 or value > 0x7FFFFFFF:
        raise ValueError("sleb128 value %d does not fit in 32 bits" % value)
    out = bytearray()
    more = True
    while more:
        byte = value & 0x7F
        value >>= 7
        if (value == 0 and not byte & 0x40) or (value == -1 and byte & 0x40):
            more = False
        else:
            byte |= 0x80
        out.append(byte)
    return bytes(out)


def uleb128_size(value: int) -> int:
    """Number of bytes :func:`encode_uleb128` would produce."""
    if value < 0:
        raise ValueError("uleb128 cannot encode negative value %d" % value)
    size = 1
    value >>= 7
    while value:
        size += 1
        value >>= 7
    return size


def sleb128_size(value: int) -> int:
    """Number of bytes :func:`encode_sleb128` would produce."""
    size = 1
    while True:
        byte = value & 0x7F
        value >>= 7
        if (value == 0 and not byte & 0x40) or (value == -1 and byte & 0x40):
            return size
        size += 1


class Leb128Writer:
    """Tiny append-only buffer with LEB128 helpers (used by the DEX writer)."""

    __slots__ = ("buffer",)

    def __init__(self) -> None:
        self.buffer = bytearray()

    def write(self, data: bytes) -> None:
        self.buffer += data

    def write_uleb128(self, value: int) -> None:
        self.buffer += encode_uleb128(value)

    def write_sleb128(self, value: int) -> None:
        self.buffer += encode_sleb128(value)

    def write_byte(self, value: int) -> None:
        self.buffer.append(value & 0xFF)

    def tell(self) -> int:
        return len(self.buffer)

    def tobytes(self) -> bytes:
        return bytes(self.buffer)
