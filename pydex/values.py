"""Encoded values, annotations, static values and annotation directories.

This module implements the ``encoded_value`` / ``encoded_annotation`` /
``encoded_array`` family from the DEX specification, plus
``annotations_directory_item``.

Values are stored in *resolved* form (strings, descriptors, ``FieldRef``...)
rather than raw indexes, so they survive pool rebuilds.  Parsing takes a
resolver object, serialisation takes an interner object; both are tiny
interfaces implemented by :class:`pydex.dexfile.DexFile` (resolver) and
:class:`pydex.builder.DexBuilder` (interner).
"""
from __future__ import annotations

import struct
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .errors import DexParseError, DexWriteError
from .leb128 import encode_sleb128, encode_uleb128, read_sleb128, read_uleb128
from .pools import FieldRef, MethodRef, Proto
from .reader import DexBuffer

__all__ = [
    "VALUE_BYTE",
    "VALUE_SHORT",
    "VALUE_CHAR",
    "VALUE_INT",
    "VALUE_LONG",
    "VALUE_FLOAT",
    "VALUE_DOUBLE",
    "VALUE_METHOD_TYPE",
    "VALUE_METHOD_HANDLE",
    "VALUE_STRING",
    "VALUE_TYPE",
    "VALUE_FIELD",
    "VALUE_METHOD",
    "VALUE_ENUM",
    "VALUE_ARRAY",
    "VALUE_ANNOTATION",
    "VALUE_NULL",
    "VALUE_BOOLEAN",
    "VISIBILITY_BUILD",
    "VISIBILITY_RUNTIME",
    "VISIBILITY_SYSTEM",
    "EncodedValue",
    "PrimitiveValue",
    "StringValue",
    "TypeValue",
    "FieldValue",
    "MethodValue",
    "EnumValue",
    "MethodTypeValue",
    "MethodHandleValue",
    "ArrayValue",
    "AnnotationValue",
    "Annotation",
    "AnnotationElement",
    "AnnotationSet",
    "AnnotationsDirectory",
    "MethodHandle",
    "CallSite",
    "parse_encoded_value",
    "encode_encoded_value",
    "parse_encoded_annotation",
    "encode_encoded_annotation",
    "parse_encoded_array",
    "encode_encoded_array",
    "parse_annotations_directory",
    "encode_annotations_directory",
    "value_type_name",
]

# ----------------------------------------------------------------------
# value type codes (DEX spec 1.1: value formats)
# ----------------------------------------------------------------------
VALUE_BYTE = 0x00
VALUE_SHORT = 0x02
VALUE_CHAR = 0x03
VALUE_INT = 0x04
VALUE_LONG = 0x06
VALUE_FLOAT = 0x10
VALUE_DOUBLE = 0x11
VALUE_METHOD_TYPE = 0x15
VALUE_METHOD_HANDLE = 0x16
VALUE_STRING = 0x17
VALUE_TYPE = 0x18
VALUE_FIELD = 0x19
VALUE_METHOD = 0x1A
VALUE_ENUM = 0x1B
VALUE_ARRAY = 0x1C
VALUE_ANNOTATION = 0x1D
VALUE_NULL = 0x1E
VALUE_BOOLEAN = 0x1F

_VALUE_TYPE_NAMES = {
    VALUE_BYTE: "byte",
    VALUE_SHORT: "short",
    VALUE_CHAR: "char",
    VALUE_INT: "int",
    VALUE_LONG: "long",
    VALUE_FLOAT: "float",
    VALUE_DOUBLE: "double",
    VALUE_METHOD_TYPE: "method_type",
    VALUE_METHOD_HANDLE: "method_handle",
    VALUE_STRING: "string",
    VALUE_TYPE: "type",
    VALUE_FIELD: "field",
    VALUE_METHOD: "method",
    VALUE_ENUM: "enum",
    VALUE_ARRAY: "array",
    VALUE_ANNOTATION: "annotation",
    VALUE_NULL: "null",
    VALUE_BOOLEAN: "boolean",
}

#: Which primitive types are signed (used for minimal size encoding)
_SIGNED_PRIMITIVES = {VALUE_BYTE, VALUE_SHORT, VALUE_INT, VALUE_LONG}
_UNSIGNED_PRIMITIVES = {VALUE_CHAR}
_INDEX_VALUES = {VALUE_STRING, VALUE_TYPE, VALUE_FIELD, VALUE_METHOD, VALUE_ENUM,
                 VALUE_METHOD_TYPE, VALUE_METHOD_HANDLE}

VISIBILITY_BUILD = 0
VISIBILITY_RUNTIME = 1
VISIBILITY_SYSTEM = 2

_VISIBILITY_NAMES = {"build": VISIBILITY_BUILD, "runtime": VISIBILITY_RUNTIME, "system": VISIBILITY_SYSTEM}


def value_type_name(value_type: int) -> str:
    return _VALUE_TYPE_NAMES.get(value_type, "0x%02x" % value_type)


class MethodHandle:
    """A ``method_handle_item`` (DEX 038+)."""

    __slots__ = ("handle_type", "field", "method")

    STATIC_PUT = 0x00
    STATIC_GET = 0x01
    INSTANCE_PUT = 0x02
    INSTANCE_GET = 0x03
    INVOKE_STATIC = 0x04
    INVOKE_INSTANCE = 0x05
    INVOKE_CONSTRUCTOR = 0x06
    INVOKE_DIRECT = 0x07
    INVOKE_INTERFACE = 0x08

    NAMES = {
        STATIC_PUT: "static-put",
        STATIC_GET: "static-get",
        INSTANCE_PUT: "instance-put",
        INSTANCE_GET: "instance-get",
        INVOKE_STATIC: "invoke-static",
        INVOKE_INSTANCE: "invoke-instance",
        INVOKE_CONSTRUCTOR: "invoke-constructor",
        INVOKE_DIRECT: "invoke-direct",
        INVOKE_INTERFACE: "invoke-interface",
    }

    def __init__(self, handle_type: int, field: Optional[FieldRef] = None,
                 method: Optional[MethodRef] = None) -> None:
        self.handle_type = handle_type
        self.field = field
        self.method = method

    @property
    def is_field_accessor(self) -> bool:
        return self.handle_type <= self.INSTANCE_GET

    @property
    def name(self) -> str:
        return self.NAMES.get(self.handle_type, "handle-0x%x" % self.handle_type)

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, MethodHandle)
            and other.handle_type == self.handle_type
            and other.field == self.field
            and other.method == self.method
        )

    def __hash__(self) -> int:
        return hash((self.handle_type, self.field, self.method))

    def __repr__(self) -> str:
        target = self.field if self.field is not None else self.method
        return "<MethodHandle %s %s>" % (self.name, target)


class CallSite:
    """A ``call_site_id_item`` target: a method handle plus bootstrap arguments."""

    __slots__ = ("name", "method_handle", "method_type", "extra_arguments")

    def __init__(
        self,
        name: str,
        method_handle: MethodHandle,
        method_type: Proto,
        extra_arguments: Sequence["EncodedValue"] = (),
    ) -> None:
        self.name = name
        self.method_handle = method_handle
        self.method_type = method_type
        self.extra_arguments: List["EncodedValue"] = list(extra_arguments)

    def to_encoded_array(self) -> List["EncodedValue"]:
        values: List["EncodedValue"] = [
            MethodHandleValue(self.method_handle),
            StringValue(self.name),
            MethodTypeValue(self.method_type),
        ]
        values.extend(self.extra_arguments)
        return values

    @classmethod
    def from_encoded_array(cls, values: Sequence["EncodedValue"]) -> "CallSite":
        if len(values) < 3:
            raise DexParseError("call site array must have at least 3 elements")
        handle, name, proto = values[0], values[1], values[2]
        if not isinstance(handle, MethodHandleValue):
            raise DexParseError("call site element 0 must be a method handle")
        if not isinstance(name, StringValue):
            raise DexParseError("call site element 1 must be a string")
        if not isinstance(proto, MethodTypeValue):
            raise DexParseError("call site element 2 must be a method type")
        return cls(name.value, handle.value, proto.value, list(values[3:]))

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, CallSite)
            and other.name == self.name
            and other.method_handle == self.method_handle
            and other.method_type == self.method_type
            and other.extra_arguments == self.extra_arguments
        )

    def __hash__(self) -> int:
        return hash((self.name, self.method_handle, self.method_type))

    def __repr__(self) -> str:
        return "<CallSite %s>" % self.name


# ----------------------------------------------------------------------
# encoded value model
# ----------------------------------------------------------------------
class EncodedValue:
    """Base class of every ``encoded_value`` variant."""

    __slots__ = ()
    value_type = -1

    def to_bytes(self, interner: Any) -> bytes:
        raise NotImplementedError

    @property
    def type_name(self) -> str:
        return value_type_name(self.value_type)


class PrimitiveValue(EncodedValue):
    """byte/short/char/int/long/float/double/boolean/null values."""

    __slots__ = ("value_type", "value")

    def __init__(self, value_type: int, value: Any) -> None:
        self.value_type = value_type
        self.value = value

    # convenience constructors -------------------------------------------
    @classmethod
    def byte(cls, value: int) -> "PrimitiveValue":
        return cls(VALUE_BYTE, value)

    @classmethod
    def short(cls, value: int) -> "PrimitiveValue":
        return cls(VALUE_SHORT, value)

    @classmethod
    def char(cls, value: int) -> "PrimitiveValue":
        return cls(VALUE_CHAR, value)

    @classmethod
    def int(cls, value: int) -> "PrimitiveValue":
        return cls(VALUE_INT, value)

    @classmethod
    def long(cls, value: int) -> "PrimitiveValue":
        return cls(VALUE_LONG, value)

    @classmethod
    def float(cls, value: float) -> "PrimitiveValue":
        return cls(VALUE_FLOAT, value)

    @classmethod
    def double(cls, value: float) -> "PrimitiveValue":
        return cls(VALUE_DOUBLE, value)

    @classmethod
    def boolean(cls, value: bool) -> "PrimitiveValue":
        return cls(VALUE_BOOLEAN, bool(value))

    @classmethod
    def null(cls) -> "PrimitiveValue":
        return cls(VALUE_NULL, None)

    def to_bytes(self, interner: Any) -> bytes:
        vt = self.value_type
        if vt == VALUE_NULL:
            return bytes([vt])
        if vt == VALUE_BOOLEAN:
            # value lives in value_arg; no payload bytes
            return bytes([vt | ((1 if self.value else 0) << 5)])
        if vt == VALUE_FLOAT:
            raw = struct.pack("<f", float(self.value))
            return bytes([vt | (3 << 5)]) + raw
        if vt == VALUE_DOUBLE:
            raw = struct.pack("<d", float(self.value))
            return bytes([vt | (7 << 5)]) + raw
        if vt in _SIGNED_PRIMITIVES:
            raw = _minimal_signed(int(self.value))
            return bytes([vt | ((len(raw) - 1) << 5)]) + raw
        if vt in _UNSIGNED_PRIMITIVES:
            raw = _minimal_unsigned(int(self.value))
            return bytes([vt | ((len(raw) - 1) << 5)]) + raw
        raise DexWriteError("cannot encode primitive value type 0x%02x" % vt)

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, PrimitiveValue)
            and other.value_type == self.value_type
            and other.value == self.value
        )

    def __hash__(self) -> int:
        return hash((self.value_type, self.value))

    def __repr__(self) -> str:
        return "<%s %r>" % (self.type_name, self.value)


def _minimal_signed(value: int) -> bytes:
    """Minimal length little endian two's complement encoding."""
    for size in range(1, 9):
        low = -(1 << (size * 8 - 1))
        high = (1 << (size * 8 - 1)) - 1
        if low <= value <= high:
            return int(value).to_bytes(size, "little", signed=True)
    raise DexWriteError("value %d does not fit in 64 bits" % value)


def _minimal_unsigned(value: int) -> bytes:
    for size in range(1, 5):
        if 0 <= value < (1 << (size * 8)):
            return int(value).to_bytes(size, "little", signed=False)
    raise DexWriteError("value %d does not fit in 32 bits" % value)


class _IndexValue(EncodedValue):
    """Base for values that encode a pool index."""

    __slots__ = ("value",)

    def _index(self, interner: Any) -> int:
        raise NotImplementedError


class StringValue(_IndexValue):
    __slots__ = ()
    value_type = VALUE_STRING

    def __init__(self, value: str) -> None:
        self.value = value

    def _index(self, interner: Any) -> int:
        return interner.string_index(self.value)

    def to_bytes(self, interner: Any) -> bytes:
        raw = _minimal_unsigned(self._index(interner))
        return bytes([self.value_type | ((len(raw) - 1) << 5)]) + raw

    def __eq__(self, other: object) -> bool:
        return isinstance(other, StringValue) and other.value == self.value

    def __hash__(self) -> int:
        return hash((self.value_type, self.value))

    def __repr__(self) -> str:
        return "<string %r>" % self.value


class TypeValue(StringValue):
    __slots__ = ()
    value_type = VALUE_TYPE

    def _index(self, interner: Any) -> int:
        return interner.type_index(self.value)

    def __repr__(self) -> str:
        return "<type %r>" % self.value


class FieldValue(_IndexValue):
    __slots__ = ()
    value_type = VALUE_FIELD

    def __init__(self, value: FieldRef) -> None:
        self.value = value

    def _index(self, interner: Any) -> int:
        return interner.field_index(self.value)

    def to_bytes(self, interner: Any) -> bytes:
        raw = _minimal_unsigned(self._index(interner))
        return bytes([self.value_type | ((len(raw) - 1) << 5)]) + raw

    def __eq__(self, other: object) -> bool:
        return type(self) is type(other) and other.value == self.value

    def __hash__(self) -> int:
        return hash((self.value_type, self.value))

    def __repr__(self) -> str:
        return "<%s %s>" % (self.type_name, self.value)


class MethodValue(FieldValue):
    __slots__ = ()
    value_type = VALUE_METHOD

    def __init__(self, value: MethodRef) -> None:
        self.value = value

    def _index(self, interner: Any) -> int:
        return interner.method_index(self.value)


class EnumValue(FieldValue):
    __slots__ = ()
    value_type = VALUE_ENUM


class MethodTypeValue(_IndexValue):
    __slots__ = ()
    value_type = VALUE_METHOD_TYPE

    def __init__(self, value: Proto) -> None:
        self.value = value

    def _index(self, interner: Any) -> int:
        return interner.proto_index(self.value)

    def to_bytes(self, interner: Any) -> bytes:
        raw = _minimal_unsigned(self._index(interner))
        return bytes([self.value_type | ((len(raw) - 1) << 5)]) + raw

    def __eq__(self, other: object) -> bool:
        return isinstance(other, MethodTypeValue) and other.value == self.value

    def __hash__(self) -> int:
        return hash((self.value_type, self.value))

    def __repr__(self) -> str:
        return "<method_type %s>" % (self.value.descriptor,)


class MethodHandleValue(_IndexValue):
    __slots__ = ()
    value_type = VALUE_METHOD_HANDLE

    def __init__(self, value: MethodHandle) -> None:
        self.value = value

    def _index(self, interner: Any) -> int:
        return interner.method_handle_index(self.value)

    def to_bytes(self, interner: Any) -> bytes:
        raw = _minimal_unsigned(self._index(interner))
        return bytes([self.value_type | ((len(raw) - 1) << 5)]) + raw

    def __eq__(self, other: object) -> bool:
        return isinstance(other, MethodHandleValue) and other.value == self.value

    def __hash__(self) -> int:
        return hash((self.value_type, self.value))

    def __repr__(self) -> str:
        return "<method_handle %r>" % (self.value,)


class ArrayValue(EncodedValue):
    __slots__ = ("values",)
    value_type = VALUE_ARRAY

    def __init__(self, values: Sequence[EncodedValue] = ()) -> None:
        self.values: List[EncodedValue] = list(values)

    def to_bytes(self, interner: Any) -> bytes:
        out = bytearray([self.value_type])
        out += encode_uleb128(len(self.values))
        for value in self.values:
            out += value.to_bytes(interner)
        return bytes(out)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, ArrayValue) and other.values == self.values

    def __hash__(self) -> int:
        return hash((self.value_type, tuple(self.values)))

    def __repr__(self) -> str:
        return "<array %r>" % (self.values,)


class AnnotationValue(EncodedValue):
    __slots__ = ("value",)
    value_type = VALUE_ANNOTATION

    def __init__(self, value: "Annotation") -> None:
        self.value = value

    def to_bytes(self, interner: Any) -> bytes:
        return bytes([self.value_type]) + encode_encoded_annotation(self.value, interner)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, AnnotationValue) and other.value == self.value

    def __hash__(self) -> int:
        return hash((self.value_type, self.value))

    def __repr__(self) -> str:
        return "<annotation %r>" % (self.value,)


# ----------------------------------------------------------------------
# annotations
# ----------------------------------------------------------------------
class AnnotationElement:
    """A ``name = value`` pair inside an annotation."""

    __slots__ = ("name", "value")

    def __init__(self, name: str, value: EncodedValue) -> None:
        self.name = name
        self.value = value

    def __eq__(self, other: object) -> bool:
        return isinstance(other, AnnotationElement) and other.name == self.name and other.value == self.value

    def __hash__(self) -> int:
        return hash((self.name, self.value))

    def __repr__(self) -> str:
        return "<%s=%r>" % (self.name, self.value)


class Annotation:
    """An ``encoded_annotation`` with its visibility."""

    __slots__ = ("type", "visibility", "elements")

    def __init__(
        self,
        type: str,
        elements: Optional[Sequence[AnnotationElement]] = None,
        visibility: int = VISIBILITY_RUNTIME,
    ) -> None:
        self.type = type
        self.visibility = visibility
        self.elements: List[AnnotationElement] = list(elements or ())

    def get(self, name: str) -> Optional[EncodedValue]:
        for element in self.elements:
            if element.name == name:
                return element.value
        return None

    def set(self, name: str, value: EncodedValue) -> None:
        for element in self.elements:
            if element.name == name:
                element.value = value
                return
        self.elements.append(AnnotationElement(name, value))

    @property
    def visibility_name(self) -> str:
        for name, value in _VISIBILITY_NAMES.items():
            if value == self.visibility:
                return name
        return "0x%x" % self.visibility

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, Annotation)
            and other.type == self.type
            and other.visibility == self.visibility
            and other.elements == self.elements
        )

    def __hash__(self) -> int:
        return hash((self.type, self.visibility, tuple(self.elements)))

    def __repr__(self) -> str:
        return "<Annotation %s %s elements=%d>" % (self.visibility_name, self.type, len(self.elements))


class AnnotationSet:
    """An ``annotation_set_item``: a list of annotations."""

    __slots__ = ("annotations",)

    def __init__(self, annotations: Sequence[Annotation] = ()) -> None:
        self.annotations: List[Annotation] = list(annotations)

    def get(self, annotation_type: str) -> Optional[Annotation]:
        for annotation in self.annotations:
            if annotation.type == annotation_type:
                return annotation
        return None

    def __len__(self) -> int:
        return len(self.annotations)

    def __iter__(self):
        return iter(self.annotations)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, AnnotationSet) and other.annotations == self.annotations

    def __hash__(self) -> int:
        return hash(tuple(self.annotations))

    def __repr__(self) -> str:
        return "<AnnotationSet %d>" % len(self.annotations)


class AnnotationsDirectory:
    """``annotations_directory_item``."""

    __slots__ = ("class_annotations", "field_annotations", "method_annotations", "parameter_annotations")

    def __init__(
        self,
        class_annotations: Optional[AnnotationSet] = None,
        field_annotations: Optional[Dict[FieldRef, AnnotationSet]] = None,
        method_annotations: Optional[Dict[MethodRef, AnnotationSet]] = None,
        parameter_annotations: Optional[Dict[MethodRef, List[Optional[AnnotationSet]]]] = None,
    ) -> None:
        self.class_annotations = class_annotations
        self.field_annotations: Dict[FieldRef, AnnotationSet] = dict(field_annotations or {})
        self.method_annotations: Dict[MethodRef, AnnotationSet] = dict(method_annotations or {})
        self.parameter_annotations: Dict[MethodRef, List[Optional[AnnotationSet]]] = dict(
            parameter_annotations or {}
        )

    def __bool__(self) -> bool:
        return bool(
            self.class_annotations
            or self.field_annotations
            or self.method_annotations
            or self.parameter_annotations
        )

    def __repr__(self) -> str:
        return "<AnnotationsDirectory class=%s fields=%d methods=%d params=%d>" % (
            bool(self.class_annotations),
            len(self.field_annotations),
            len(self.method_annotations),
            len(self.parameter_annotations),
        )


# ----------------------------------------------------------------------
# parsing
# ----------------------------------------------------------------------
def parse_encoded_value(
    buf: DexBuffer,
    offset: int,
    resolver: Any,
    limit: Optional[int] = None,
) -> Tuple[EncodedValue, int]:
    """Decode one ``encoded_value``; returns ``(value, next_offset)``."""
    if limit is None:
        limit = len(buf)
    if offset >= limit:
        raise DexParseError("truncated encoded_value at 0x%x" % offset)
    header = buf.u1(offset)
    value_type = header & 0x1F
    value_arg = header >> 5
    pos = offset + 1
    size = value_arg + 1
    if value_type == VALUE_NULL:
        return PrimitiveValue.null(), pos
    if value_type == VALUE_BOOLEAN:
        # DEX booleans store the value in value_arg and have no payload.
        return PrimitiveValue.boolean(bool(value_arg)), pos
    if value_type in (VALUE_BYTE, VALUE_SHORT, VALUE_INT, VALUE_LONG):
        raw = _read_sized(buf, pos, size, limit)
        return PrimitiveValue(value_type, int.from_bytes(raw, "little", signed=True)), pos + size
    if value_type == VALUE_CHAR:
        raw = _read_sized(buf, pos, size, limit)
        return PrimitiveValue(value_type, int.from_bytes(raw, "little", signed=False)), pos + size
    if value_type == VALUE_FLOAT:
        if size != 4:
            raise DexParseError("float encoded_value with value_arg %d at 0x%x" % (value_arg, offset))
        return PrimitiveValue(VALUE_FLOAT, struct.unpack("<f", buf.read(pos, 4))[0]), pos + 4
    if value_type == VALUE_DOUBLE:
        if size != 8:
            raise DexParseError("double encoded_value with value_arg %d at 0x%x" % (value_arg, offset))
        return PrimitiveValue(VALUE_DOUBLE, struct.unpack("<d", buf.read(pos, 8))[0]), pos + 8
    if value_type in _INDEX_VALUES:
        raw = _read_sized(buf, pos, size, limit)
        index = int.from_bytes(raw, "little", signed=False)
        next_pos = pos + size
        if value_type == VALUE_STRING:
            return StringValue(resolver.string(index)), next_pos
        if value_type == VALUE_TYPE:
            return TypeValue(resolver.type(index)), next_pos
        if value_type == VALUE_FIELD:
            return FieldValue(resolver.field(index)), next_pos
        if value_type == VALUE_METHOD:
            return MethodValue(resolver.method(index)), next_pos
        if value_type == VALUE_ENUM:
            return EnumValue(resolver.field(index)), next_pos
        if value_type == VALUE_METHOD_TYPE:
            return MethodTypeValue(resolver.proto(index)), next_pos
        if value_type == VALUE_METHOD_HANDLE:
            return MethodHandleValue(resolver.method_handle(index)), next_pos
    if value_type == VALUE_ARRAY:
        count, pos = read_uleb128(buf.data, pos, limit)
        values: List[EncodedValue] = []
        for _ in range(count):
            value, pos = parse_encoded_value(buf, pos, resolver, limit)
            values.append(value)
        return ArrayValue(values), pos
    if value_type == VALUE_ANNOTATION:
        annotation, pos = parse_encoded_annotation(buf, pos, resolver, limit)
        return AnnotationValue(annotation), pos
    raise DexParseError("unknown encoded_value type 0x%02x at 0x%x" % (value_type, offset))


def _read_sized(buf: DexBuffer, offset: int, size: int, limit: int) -> bytes:
    if offset + size > limit:
        raise DexParseError("truncated encoded_value payload at 0x%x" % offset)
    return buf.read(offset, size)


def parse_encoded_annotation(
    buf: DexBuffer,
    offset: int,
    resolver: Any,
    limit: Optional[int] = None,
    visibility: int = VISIBILITY_RUNTIME,
) -> Tuple[Annotation, int]:
    """Decode an ``encoded_annotation`` (without the visibility byte)."""
    if limit is None:
        limit = len(buf)
    type_idx, pos = read_uleb128(buf.data, offset, limit)
    size, pos = read_uleb128(buf.data, pos, limit)
    elements: List[AnnotationElement] = []
    for _ in range(size):
        name_idx, pos = read_uleb128(buf.data, pos, limit)
        value, pos = parse_encoded_value(buf, pos, resolver, limit)
        elements.append(AnnotationElement(resolver.string(name_idx), value))
    return Annotation(resolver.type(type_idx), elements, visibility), pos


def parse_encoded_array(
    buf: DexBuffer, offset: int, resolver: Any, limit: Optional[int] = None
) -> Tuple[List[EncodedValue], int]:
    """Decode an ``encoded_array``; returns ``(values, next_offset)``."""
    if limit is None:
        limit = len(buf)
    size, pos = read_uleb128(buf.data, offset, limit)
    values: List[EncodedValue] = []
    for _ in range(size):
        value, pos = parse_encoded_value(buf, pos, resolver, limit)
        values.append(value)
    return values, pos


def parse_annotation_set(buf: DexBuffer, offset: int, resolver: Any) -> AnnotationSet:
    """Decode an ``annotation_set_item``."""
    size = buf.u4(offset)
    annotations: List[Annotation] = []
    for i in range(size):
        item_off = buf.u4(offset + 4 + i * 4)
        visibility = buf.u1(item_off)
        annotation, _ = parse_encoded_annotation(buf, item_off + 1, resolver, visibility=visibility)
        annotations.append(annotation)
    return AnnotationSet(annotations)


def parse_annotations_directory(
    buf: DexBuffer, offset: int, resolver: Any, resolve_field: Callable[[int], FieldRef],
    resolve_method: Callable[[int], MethodRef],
) -> AnnotationsDirectory:
    """Decode an ``annotations_directory_item``."""
    class_annotations_off, fields_size, methods_size, params_size = struct.unpack_from(
        "<IIII", buf.data, offset
    )
    directory = AnnotationsDirectory()
    if class_annotations_off:
        directory.class_annotations = parse_annotation_set(buf, class_annotations_off, resolver)
    pos = offset + 16
    for _ in range(fields_size):
        field_idx, annotations_off = struct.unpack_from("<II", buf.data, pos)
        pos += 8
        directory.field_annotations[resolve_field(field_idx)] = parse_annotation_set(
            buf, annotations_off, resolver
        )
    for _ in range(methods_size):
        method_idx, annotations_off = struct.unpack_from("<II", buf.data, pos)
        pos += 8
        directory.method_annotations[resolve_method(method_idx)] = parse_annotation_set(
            buf, annotations_off, resolver
        )
    for _ in range(params_size):
        method_idx, annotations_off = struct.unpack_from("<II", buf.data, pos)
        pos += 8
        count = buf.u4(annotations_off)
        sets: List[Optional[AnnotationSet]] = []
        for i in range(count):
            set_off = buf.u4(annotations_off + 4 + i * 4)
            sets.append(parse_annotation_set(buf, set_off, resolver) if set_off else None)
        directory.parameter_annotations[resolve_method(method_idx)] = sets
    return directory


# ----------------------------------------------------------------------
# encoding
# ----------------------------------------------------------------------
def encode_encoded_value(value: EncodedValue, interner: Any) -> bytes:
    return value.to_bytes(interner)


def encode_encoded_annotation(annotation: Annotation, interner: Any) -> bytes:
    out = bytearray()
    out += encode_uleb128(interner.type_index(annotation.type))
    out += encode_uleb128(len(annotation.elements))
    for element in annotation.elements:
        out += encode_uleb128(interner.string_index(element.name))
        out += element.value.to_bytes(interner)
    return bytes(out)


def encode_encoded_array(values: Sequence[EncodedValue], interner: Any) -> bytes:
    out = bytearray()
    out += encode_uleb128(len(values))
    for value in values:
        out += value.to_bytes(interner)
    return bytes(out)


def encode_annotation_set(annotations: Sequence[Annotation], interner: Any,
                          annotation_item_offsets: Dict[int, int]) -> bytes:
    """Encode an ``annotation_set_item`` given pre-computed item offsets.

    ``annotation_item_offsets`` maps ``id(annotation)`` to its file offset.
    """
    out = bytearray()
    out += struct.pack("<I", len(annotations))
    for annotation in sorted(annotations, key=lambda a: interner.type_index(a.type)):
        out += struct.pack("<I", annotation_item_offsets[id(annotation)])
    return bytes(out)


def encode_annotations_directory(
    directory: AnnotationsDirectory,
    interner: Any,
    class_annotations_off: int,
    field_offsets: Sequence[Tuple[int, int]],
    method_offsets: Sequence[Tuple[int, int]],
    parameter_offsets: Sequence[Tuple[int, int]],
) -> bytes:
    out = bytearray()
    out += struct.pack("<IIII", class_annotations_off, len(field_offsets), len(method_offsets), len(parameter_offsets))
    for field_idx, offset in field_offsets:
        out += struct.pack("<II", field_idx, offset)
    for method_idx, offset in method_offsets:
        out += struct.pack("<II", method_idx, offset)
    for method_idx, offset in parameter_offsets:
        out += struct.pack("<II", method_idx, offset)
    return bytes(out)
