"""Read-only constant pools: strings, types, prototypes, fields and methods.

Every pool decodes lazily and caches, mirroring dexlib2's ``DexBacked*Section``
strategy: opening a 50 MB DEX costs a few array reads, and only the entries you
actually touch are decoded.  ``index_of`` builds a reverse map on first use.
"""
from __future__ import annotations

import struct
from typing import Dict, Iterator, List, Optional, Sequence, Tuple

from .descriptors import method_descriptor
from .errors import DexParseError
from .reader import DexBuffer

__all__ = ["StringPool", "TypePool", "ProtoPool", "FieldPool", "MethodPool", "Proto", "FieldRef", "MethodRef"]


class Proto:
    """A method prototype (``proto_id_item``)."""

    __slots__ = ("shorty", "return_type", "parameters", "parameters_off")

    def __init__(self, shorty: str, return_type: str, parameters: Sequence[str], parameters_off: int = 0) -> None:
        self.shorty = shorty
        self.return_type = return_type
        self.parameters: Tuple[str, ...] = tuple(parameters)
        self.parameters_off = parameters_off

    @property
    def descriptor(self) -> str:
        return method_descriptor(self.return_type, self.parameters)

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, Proto)
            and other.shorty == self.shorty
            and other.return_type == self.return_type
            and other.parameters == self.parameters
        )

    def __hash__(self) -> int:
        return hash((self.shorty, self.return_type, self.parameters))

    def __repr__(self) -> str:
        return "<Proto %s>" % self.descriptor


class FieldRef:
    """A field reference (``field_id_item``)."""

    __slots__ = ("class_type", "type", "name")

    def __init__(self, class_type: str, type: str, name: str) -> None:
        self.class_type = class_type
        self.type = type
        self.name = name

    @property
    def descriptor(self) -> str:
        return "%s->%s:%s" % (self.class_type, self.name, self.type)

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, FieldRef)
            and other.class_type == self.class_type
            and other.type == self.type
            and other.name == self.name
        )

    def __hash__(self) -> int:
        return hash((self.class_type, self.name, self.type))

    def __repr__(self) -> str:
        return "<FieldRef %s>" % self.descriptor


class MethodRef:
    """A method reference (``method_id_item``)."""

    __slots__ = ("class_type", "proto", "name")

    def __init__(self, class_type: str, proto: Proto, name: str) -> None:
        self.class_type = class_type
        self.proto = proto
        self.name = name

    @property
    def descriptor(self) -> str:
        return "%s->%s%s" % (self.class_type, self.name, self.proto.descriptor)

    @property
    def parameters(self) -> Tuple[str, ...]:
        return self.proto.parameters

    @property
    def return_type(self) -> str:
        return self.proto.return_type

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, MethodRef)
            and other.class_type == self.class_type
            and other.name == self.name
            and other.proto == self.proto
        )

    def __hash__(self) -> int:
        return hash((self.class_type, self.name, self.proto))

    def __repr__(self) -> str:
        return "<MethodRef %s>" % self.descriptor


class _Pool:
    """Common lazy-cached pool behaviour."""

    __slots__ = ("_buf", "_size", "_off", "_cache", "_reverse", "item_size", "name")

    def __init__(self, buffer: DexBuffer, size: int, offset: int, item_size: int) -> None:
        self.name = type(self).__name__
        # Validate BEFORE allocating anything.  ``size`` comes straight from a
        # 32 bit header field, so a crafted file can claim 0xFFFFFFFF entries;
        # allocating first would try to reserve gigabytes and die with
        # MemoryError instead of reporting a malformed file.
        if size and offset + size * item_size > len(buffer):
            raise DexParseError(
                "%s pool (%d items at 0x%x) extends past the buffer" % (self.name, size, offset)
            )
        self._buf = buffer
        self._size = size
        self._off = offset
        self.item_size = item_size
        # A dict, not ``[None] * size``: decoding is lazy, so pre-allocating one
        # slot per entry is pure waste (a 50 MB DEX has ~12M string slots) and
        # is exactly the allocation the check above exists to avoid.
        self._cache: Dict[int, object] = {}
        self._reverse: Optional[Dict[object, int]] = None

    # ------------------------------------------------------------------
    def __len__(self) -> int:
        return self._size

    def __bool__(self) -> bool:
        return self._size > 0

    def __getitem__(self, index: int):
        return self.get(index)

    def __iter__(self) -> Iterator[object]:
        for index in range(self._size):
            yield self.get(index)

    def _check(self, index: int) -> int:
        if not 0 <= index < self._size:
            raise IndexError("%s index %d out of range (size %d)" % (self.name, index, self._size))
        return index

    def get(self, index: int):
        self._check(index)
        item = self._cache.get(index)
        if item is None:
            item = self._decode(index)
            self._cache[index] = item
        return item

    def _decode(self, index: int):
        raise NotImplementedError

    def index_of(self, item) -> int:
        """Reverse lookup; raises ``KeyError`` when absent."""
        if self._reverse is None:
            self._reverse = {}
            for index in range(self._size - 1, -1, -1):
                self._reverse[self.get(index)] = index
        return self._reverse[item]

    def find(self, item) -> Optional[int]:
        try:
            return self.index_of(item)
        except KeyError:
            return None

    def contains(self, item) -> bool:
        return self.find(item) is not None

    def to_list(self) -> List[object]:
        return [self.get(index) for index in range(self._size)]

    def __repr__(self) -> str:
        return "<%s size=%d>" % (self.name, self._size)


class StringPool(_Pool):
    """``string_ids`` + ``string_data``."""

    __slots__ = ()

    def __init__(self, buffer: DexBuffer, size: int, offset: int) -> None:
        super().__init__(buffer, size, offset, 4)

    def _decode(self, index: int) -> str:
        data_off = self._buf.u4(self._off + index * 4)
        if data_off >= len(self._buf):
            raise DexParseError(
                "string_data offset 0x%x for string %d is outside the file" % (data_off, index)
            )
        _utf16_size, pos = self._buf.uleb128(data_off)
        text, _end = self._buf.mutf8(pos)
        return text

    def raw_data_offset(self, index: int) -> int:
        """File offset of the ``string_data_item``."""
        return self._buf.u4(self._off + self._check(index) * 4)


class TypePool(_Pool):
    """``type_ids``: indexes into the string pool."""

    __slots__ = ("strings",)

    def __init__(self, buffer: DexBuffer, size: int, offset: int, strings: StringPool) -> None:
        super().__init__(buffer, size, offset, 4)
        self.strings = strings

    def _decode(self, index: int) -> str:
        descriptor_idx = self._buf.u4(self._off + index * 4)
        return self.strings.get(descriptor_idx)


class ProtoPool(_Pool):
    """``proto_ids``: shorty, return type, parameter type list."""

    __slots__ = ("strings", "types")

    def __init__(self, buffer: DexBuffer, size: int, offset: int, strings: StringPool, types: TypePool) -> None:
        super().__init__(buffer, size, offset, 12)
        self.strings = strings
        self.types = types

    def _decode(self, index: int) -> Proto:
        pos = self._off + index * 12
        shorty_idx = self._buf.u4(pos)
        return_idx = self._buf.u4(pos + 4)
        parameters_off = self._buf.u4(pos + 8)
        parameters: Tuple[str, ...] = ()
        if parameters_off:
            size = self._buf.u4(parameters_off)
            if parameters_off + 4 + size * 2 > len(self._buf):
                raise DexParseError("type_list at 0x%x is truncated" % parameters_off)
            parameters = tuple(
                self.types.get(self._buf.u2(parameters_off + 4 + i * 2)) for i in range(size)
            )
        return Proto(self.strings.get(shorty_idx), self.types.get(return_idx), parameters, parameters_off)


class FieldPool(_Pool):
    """``field_ids``: class, type, name."""

    __slots__ = ("strings", "types")

    def __init__(self, buffer: DexBuffer, size: int, offset: int, strings: StringPool, types: TypePool) -> None:
        super().__init__(buffer, size, offset, 8)
        self.strings = strings
        self.types = types

    def _decode(self, index: int) -> FieldRef:
        pos = self._off + index * 8
        class_idx, type_idx, name_idx = struct.unpack_from("<HHI", self._buf.data, pos)
        return FieldRef(self.types.get(class_idx), self.types.get(type_idx), self.strings.get(name_idx))


class MethodPool(_Pool):
    """``method_ids``: class, prototype, name."""

    __slots__ = ("strings", "types", "protos")

    def __init__(
        self,
        buffer: DexBuffer,
        size: int,
        offset: int,
        strings: StringPool,
        types: TypePool,
        protos: ProtoPool,
    ) -> None:
        super().__init__(buffer, size, offset, 8)
        self.strings = strings
        self.types = types
        self.protos = protos

    def _decode(self, index: int) -> MethodRef:
        pos = self._off + index * 8
        class_idx, proto_idx, name_idx = struct.unpack_from("<HHI", self._buf.data, pos)
        return MethodRef(self.types.get(class_idx), self.protos.get(proto_idx), self.strings.get(name_idx))
