"""Bounds checked little endian reader used for all DEX parsing.

The reader works on a :class:`memoryview` so slicing large DEX files does not
copy data.  Every accessor validates its range and raises
:class:`~pydex.errors.DexParseError` with the offending offset, which makes
malformed/obfuscated files debuggable instead of raising ``IndexError``.
"""
from __future__ import annotations

import struct
from typing import Optional, Tuple

from .errors import DexParseError
from .leb128 import read_sleb128, read_uleb128
from .mutf8 import read_mutf8

__all__ = ["DexBuffer", "read_u1", "read_u2", "read_u4"]

_U1 = struct.Struct("<B")
_U2 = struct.Struct("<H")
_U4 = struct.Struct("<I")
_U8 = struct.Struct("<Q")
_S1 = struct.Struct("<b")
_S2 = struct.Struct("<h")
_S4 = struct.Struct("<i")
_S8 = struct.Struct("<q")


class DexBuffer:
    """A read-only, bounds checked view over a byte buffer."""

    __slots__ = ("data", "base", "name", "size")

    def __init__(self, data, base: int = 0, name: Optional[str] = None) -> None:
        if isinstance(data, DexBuffer):
            self.data = data.data
            base += data.base
            name = name or data.name
        elif isinstance(data, memoryview):
            self.data = data
        else:
            self.data = memoryview(data)
        self.base = base
        self.name = name
        self.size = len(self.data)

    # ------------------------------------------------------------------
    def _check(self, offset: int, length: int) -> int:
        if offset < 0:
            raise DexParseError("negative offset %d" % offset, None)
        if offset + length > self.size:
            raise DexParseError(
                "read of %d bytes at 0x%x is outside the buffer (size 0x%x)"
                % (length, offset, self.size)
            )
        return offset

    def read(self, offset: int, length: int) -> bytes:
        self._check(offset, length)
        return bytes(self.data[offset:offset + length])

    def view(self, offset: int, length: int) -> memoryview:
        self._check(offset, length)
        return self.data[offset:offset + length]

    # ------------------------------------------------------------------
    def u1(self, offset: int) -> int:
        return _U1.unpack_from(self.data, self._check(offset, 1))[0]

    def u2(self, offset: int) -> int:
        return _U2.unpack_from(self.data, self._check(offset, 2))[0]

    def u4(self, offset: int) -> int:
        return _U4.unpack_from(self.data, self._check(offset, 4))[0]

    def u8(self, offset: int) -> int:
        return _U8.unpack_from(self.data, self._check(offset, 8))[0]

    def s1(self, offset: int) -> int:
        return _S1.unpack_from(self.data, self._check(offset, 1))[0]

    def s2(self, offset: int) -> int:
        return _S2.unpack_from(self.data, self._check(offset, 2))[0]

    def s4(self, offset: int) -> int:
        return _S4.unpack_from(self.data, self._check(offset, 4))[0]

    def s8(self, offset: int) -> int:
        return _S8.unpack_from(self.data, self._check(offset, 8))[0]

    # ------------------------------------------------------------------
    def uleb128(self, offset: int) -> Tuple[int, int]:
        """Read a uleb128, returning ``(value, next_offset)``."""
        return read_uleb128(self.data, offset, self.size)

    def sleb128(self, offset: int) -> Tuple[int, int]:
        return read_sleb128(self.data, offset, self.size)

    def mutf8(self, offset: int) -> Tuple[str, int]:
        """Read a NUL terminated MUTF-8 string."""
        return read_mutf8(self.data, offset, self.size)

    # ------------------------------------------------------------------
    def sub(self, offset: int, length: Optional[int] = None, name: Optional[str] = None) -> "DexBuffer":
        """A sub-view starting at ``offset``."""
        if length is None:
            length = self.size - offset
        self._check(offset, length)
        return DexBuffer(self.data[offset:offset + length], self.base + offset, name or self.name)

    def __len__(self) -> int:
        return self.size

    def __repr__(self) -> str:
        return "<DexBuffer %s size=0x%x>" % (self.name or "<anonymous>", self.size)


def read_u1(data, offset: int) -> int:
    return DexBuffer(data).u1(offset)


def read_u2(data, offset: int) -> int:
    return DexBuffer(data).u2(offset)


def read_u4(data, offset: int) -> int:
    return DexBuffer(data).u4(offset)
