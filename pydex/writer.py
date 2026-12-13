"""DEX serialisation.

Two strategies are provided, both producing spec compliant DEX files:

``DexWriter.from_builder(builder)``
    A full rebuild: pools are sorted as the specification requires (UTF-16
    string order, ``(class, name, proto)`` method order...), instruction and
    value indexes are remapped, every structure is re-encoded.  Use this after
    adding/removing classes, fields or methods.

``DexWriter.from_dexfile(dex)``
    A layout preserving rebuild: every data item is copied verbatim at its
    original offset (padding gaps included) and only the header signature /
    checksum are recomputed.  With no modifications the output is byte-for-byte
    identical to the input, which makes it ideal for surgical patching and gives
    PyDex a very strong self test.  ``patch_item(offset, data)`` allows equal
    length in-place edits (e.g. swapping instruction opcodes).

Both modes finish by recomputing the SHA-1 signature (bytes 32..end) and the
Adler-32 checksum (bytes 12..end), exactly like ``dx``/``d8``/``dexlib2``.
"""
from __future__ import annotations

import hashlib
import struct
import zlib
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .builder import BuilderClass, BuilderMethod, DexBuilder, _is_direct
from .code import MethodImplementation, compute_outs_size
from .debug import encode_debug_info
from .descriptors import parameter_register_count
from .errors import DexWriteError, PoolOverflowError
from .header import ENDIAN_CONSTANT, HEADER_SIZE_V41, header_size_for_version
from .leb128 import encode_uleb128
from .mutf8 import encode_mutf8
from .opcodes import by_name
from .pools import FieldRef, MethodRef, Proto
from .values import (
    Annotation,
    AnnotationSet,
    ArrayValue,
    EncodedValue,
    MethodHandle,
    encode_encoded_annotation,
    encode_encoded_array,
)

__all__ = ["DexWriter", "PreservingDexWriter", "MAGIC_FOR_VERSION", "build_map_list"]

MAGIC_FOR_VERSION = {35: b"dex\n035\x00", 37: b"dex\n037\x00", 38: b"dex\n038\x00",
                     39: b"dex\n039\x00", 40: b"dex\n040\x00", 41: b"dex\n041\x00"}

#: map_list item type codes
ITEM_HEADER = 0x0000
ITEM_STRING_ID = 0x0001
ITEM_TYPE_ID = 0x0002
ITEM_PROTO_ID = 0x0003
ITEM_FIELD_ID = 0x0004
ITEM_METHOD_ID = 0x0005
ITEM_CLASS_DEF = 0x0006
ITEM_CALL_SITE_ID = 0x0007
ITEM_METHOD_HANDLE = 0x0008
ITEM_MAP_LIST = 0x1000
ITEM_TYPE_LIST = 0x1001
ITEM_ANNOTATION_SET_REF_LIST = 0x1002
ITEM_ANNOTATION_SET = 0x1003
ITEM_CLASS_DATA = 0x2000
ITEM_CODE = 0x2001
ITEM_STRING_DATA = 0x2002
ITEM_DEBUG_INFO = 0x2003
ITEM_ANNOTATION = 0x2004
ITEM_ENCODED_ARRAY = 0x2005
ITEM_ANNOTATIONS_DIRECTORY = 0x2006

#: canonical map_list order (matches dexlib2 / dx output)
_MAP_ORDER = (
    ITEM_HEADER,
    ITEM_STRING_ID,
    ITEM_TYPE_ID,
    ITEM_PROTO_ID,
    ITEM_FIELD_ID,
    ITEM_METHOD_ID,
    ITEM_CLASS_DEF,
    ITEM_CALL_SITE_ID,
    ITEM_METHOD_HANDLE,
    ITEM_STRING_DATA,
    ITEM_TYPE_LIST,
    ITEM_ENCODED_ARRAY,
    ITEM_ANNOTATION,
    ITEM_ANNOTATION_SET,
    ITEM_ANNOTATION_SET_REF_LIST,
    ITEM_ANNOTATIONS_DIRECTORY,
    ITEM_DEBUG_INFO,
    ITEM_CODE,
    ITEM_CLASS_DATA,
    ITEM_MAP_LIST,
)

_ALIGNMENT = {
    ITEM_TYPE_LIST: 4,
    ITEM_ANNOTATION_SET: 4,
    ITEM_ANNOTATION_SET_REF_LIST: 4,
    ITEM_ANNOTATIONS_DIRECTORY: 4,
    ITEM_CODE: 4,
    ITEM_MAP_LIST: 4,
    ITEM_STRING_DATA: 1,
    ITEM_DEBUG_INFO: 1,
    ITEM_ANNOTATION: 1,
    ITEM_ENCODED_ARRAY: 1,
    ITEM_CLASS_DATA: 1,
}

_REFERENCE_POOL = {
    "STRING": "strings",
    "TYPE": "types",
    "FIELD": "fields",
    "METHOD": "methods",
    "METHOD_PROTO": "protos",
    "CALL_SITE": "call_sites",
    "METHOD_HANDLE": "method_handles",
}


def _align(value: int, alignment: int) -> int:
    remainder = value % alignment
    return value if remainder == 0 else value + (alignment - remainder)


def _utf16_key(text: str) -> Tuple[int, ...]:
    """Sort key giving MUTF-8/UTF-16 code unit order, as required by the DEX spec."""
    raw = text.encode("utf-16-le", "surrogatepass")
    return tuple(raw[i] | (raw[i + 1] << 8) for i in range(0, len(raw), 2))


def utf16_length(text: str) -> int:
    return len(text.encode("utf-16-le", "surrogatepass")) // 2


class _Interner:
    """Maps resolved objects to their final pool indexes."""

    __slots__ = ("_pools", "_reverse")

    def __init__(self, pools: Dict[str, List[Any]]) -> None:
        self._pools = pools
        self._reverse: Dict[str, Dict[Any, int]] = {}

    def _index(self, pool: str, item: Any) -> int:
        reverse = self._reverse.get(pool)
        if reverse is None:
            reverse = {}
            for index, value in enumerate(self._pools[pool]):
                reverse.setdefault(value, index)
            self._reverse[pool] = reverse
        try:
            return reverse[item]
        except KeyError:
            raise DexWriteError("%r is not present in the %s pool" % (item, pool))

    def string_index(self, value: str) -> int:
        return self._index("strings", value)

    def type_index(self, descriptor: str) -> int:
        return self._index("types", descriptor)

    def proto_index(self, proto: Proto) -> int:
        return self._index("protos", proto)

    def field_index(self, ref: FieldRef) -> int:
        return self._index("fields", ref)

    def method_index(self, ref: MethodRef) -> int:
        return self._index("methods", ref)

    def method_handle_index(self, handle: MethodHandle) -> int:
        return self._index("method_handles", handle)


class _Section:
    """A data section being laid out."""

    __slots__ = ("item_type", "offset", "count", "alignment", "position")

    def __init__(self, item_type: int) -> None:
        self.item_type = item_type
        self.offset = 0
        self.count = 0
        self.alignment = _ALIGNMENT.get(item_type, 1)
        self.position = 0


class DexWriter:
    """Serialises a :class:`~pydex.builder.DexBuilder` into DEX bytes."""

    def __init__(self, builder: DexBuilder) -> None:
        self.builder = builder

    @classmethod
    def from_builder(cls, builder: DexBuilder) -> "DexWriter":
        return cls(builder)

    @classmethod
    def from_dexfile(cls, dex) -> "PreservingDexWriter":
        return PreservingDexWriter(dex)

    # ------------------------------------------------------------------
    def write(self) -> bytes:
        builder = self.builder
        self._collect_references(builder)
        frozen = _FrozenPools(builder)
        interner = frozen.interner
        self._remap_instruction_indexes(builder, frozen)
        data = self._write_file(builder, frozen, interner)
        return data

    # ------------------------------------------------------------------
    def _collect_references(self, builder: DexBuilder) -> None:
        """Intern every object the builder refers to into its pools.

        Newly created classes/fields/methods may reference types, strings and
        values that were never added to a pool; this pass makes sure the writer
        can resolve them (and that indexes are stable before freezing).
        """
        pools = builder.pools
        for field_ref in pools.fields.items:
            pools.intern_field_ref(field_ref)
        for method_ref in pools.methods.items:
            pools.intern_method_ref(method_ref)
        for proto in pools.protos.items:
            pools.intern_proto_object(proto)

        for builder_class in builder.classes:
            pools.intern_type(builder_class.type)
            if builder_class.superclass:
                pools.intern_type(builder_class.superclass)
            for interface in builder_class.interfaces:
                pools.intern_type(interface)
            if builder_class.source_file:
                pools.intern_string(builder_class.source_file)
            self._collect_annotation_set(builder_class.annotations)
            for field in builder_class.fields:
                pools.intern_field(builder_class.type, field.name, field.type)
                self._collect_annotation_set(field.annotations)
                self._collect_value(field.static_value)
            for method in builder_class.methods:
                pools.intern_method(
                    builder_class.type, method.name, method.return_type, method.parameters
                )
                self._collect_annotation_set(method.annotations)
                for param_set in method.parameter_annotations:
                    self._collect_annotation_set(param_set)
                implementation = method.implementation
                if implementation is None:
                    continue
                debug_info = implementation.debug_info
                if debug_info:
                    for name in debug_info.parameter_names:
                        if name:
                            pools.intern_string(name)
                    for item in debug_info.items:
                        for attribute in ("name", "signature"):
                            value = getattr(item, attribute, None)
                            if value:
                                pools.intern_string(value)
                        value = getattr(item, "type", None)
                        if value:
                            pools.intern_type(value)
                for block in implementation.try_blocks:
                    for handler in block.handlers:
                        if handler.exception_type:
                            pools.intern_type(handler.exception_type)

        for handle in pools.method_handles.items:
            if handle.field is not None:
                pools.intern_field_ref(handle.field)
            if handle.method is not None:
                pools.intern_method_ref(handle.method)
        for call_site in pools.call_sites.items:
            if call_site.method_handle.field is not None:
                pools.intern_field_ref(call_site.method_handle.field)
            if call_site.method_handle.method is not None:
                pools.intern_method_ref(call_site.method_handle.method)
            pools.intern_proto_object(call_site.method_type)
            pools.intern_string(call_site.name)
            for value in call_site.extra_arguments:
                self._collect_value(value)

    def _collect_annotation_set(self, annotation_set: Optional[AnnotationSet]) -> None:
        if not annotation_set:
            return
        for annotation in annotation_set.annotations:
            self._collect_annotation(annotation)

    def _collect_annotation(self, annotation: Annotation) -> None:
        pools = self.builder.pools
        pools.intern_type(annotation.type)
        for element in annotation.elements:
            pools.intern_string(element.name)
            self._collect_value(element.value)

    def _collect_value(self, value: Optional[EncodedValue]) -> None:
        from .values import (
            ArrayValue,
            AnnotationValue,
            EnumValue,
            FieldValue,
            MethodHandleValue,
            MethodTypeValue,
            MethodValue,
            StringValue,
            TypeValue,
        )

        if value is None:
            return
        pools = self.builder.pools
        if isinstance(value, TypeValue):
            pools.intern_type(value.value)
        elif isinstance(value, StringValue):
            pools.intern_string(value.value)
        elif isinstance(value, MethodValue):
            pools.intern_method_ref(value.value)
        elif isinstance(value, (FieldValue, EnumValue)):
            pools.intern_field_ref(value.value)
        elif isinstance(value, MethodTypeValue):
            pools.intern_proto_object(value.value)
        elif isinstance(value, MethodHandleValue):
            if value.value.field is not None:
                pools.intern_field_ref(value.value.field)
            if value.value.method is not None:
                pools.intern_method_ref(value.value.method)
            pools.method_handles.intern(value.value)
        elif isinstance(value, ArrayValue):
            for element in value.values:
                self._collect_value(element)
        elif isinstance(value, AnnotationValue):
            self._collect_annotation(value.value)

    # ------------------------------------------------------------------
    def _remap_instruction_indexes(self, builder: DexBuilder, frozen: "_FrozenPools") -> None:
        """Rewrite instruction pool indexes from insertion order to sorted order."""
        maps = frozen.index_maps()
        for builder_class in builder.classes:
            for method in builder_methods(builder_class):
                impl = method.implementation
                if impl is None:
                    continue
                for instruction in impl.instructions:
                    if instruction.is_payload:
                        continue
                    self._remap_operand(instruction, "index", instruction.opcode.reference_type, maps)
                    self._remap_operand(instruction, "index2", instruction.opcode.reference_type2, maps)

    @staticmethod
    def _remap_operand(instruction, operand: str, reference_type: str, maps: Dict[str, List[int]]) -> None:
        if operand not in instruction.operands:
            return
        pool = _REFERENCE_POOL.get(reference_type)
        if pool is None:
            return
        mapping = maps.get(pool)
        if mapping is None:
            return
        old = instruction.operands[operand]
        if 0 <= old < len(mapping):
            instruction.operands[operand] = mapping[old]
        # auto-promote const-string to const-string/jumbo when the index grows
        if (
            operand == "index"
            and instruction.opcode.name == "const-string"
            and instruction.operands[operand] > 0xFFFF
        ):
            instruction.opcode = by_name("const-string/jumbo")

    # ------------------------------------------------------------------
    def _write_file(self, builder: DexBuilder, frozen: "_FrozenPools", interner: _Interner) -> bytes:
        header_size = header_size_for_version(builder.version)
        strings = frozen.strings
        types = frozen.types
        protos = frozen.protos
        fields = frozen.fields
        methods = frozen.methods
        classes = frozen.classes
        method_handles = frozen.method_handles
        call_sites = frozen.call_sites

        index_size = (
            header_size
            + len(strings) * 4
            + len(types) * 4
            + len(protos) * 12
            + len(fields) * 8
            + len(methods) * 8
            + len(classes) * 32
            + len(call_sites) * 4
            + len(method_handles) * 8
        )

        out = bytearray()
        out += b"\x00" * index_size  # header + index sections, filled in later

        # ------------------------------------------------------------------
        # data section, in dependency order
        # ------------------------------------------------------------------
        string_offsets: Dict[str, int] = {}
        section_offsets: Dict[int, int] = {}
        section_counts: Dict[int, int] = {}

        def begin(item_type: int) -> None:
            nonlocal out
            while len(out) % _ALIGNMENT.get(item_type, 1):
                out.append(0)
            section_offsets[item_type] = len(out)
            section_counts[item_type] = 0

        def add(item_type: int, data: bytes) -> int:
            nonlocal out
            if _ALIGNMENT.get(item_type, 1) > 1:
                while len(out) % _ALIGNMENT[item_type]:
                    out.append(0)
            offset = len(out)
            out += data
            section_counts[item_type] = section_counts.get(item_type, 0) + 1
            return offset

        # 1. string data
        begin(ITEM_STRING_DATA)
        for text in strings:
            data = encode_uleb128(utf16_length(text)) + encode_mutf8(text) + b"\x00"
            string_offsets[text] = add(ITEM_STRING_DATA, data)

        # 2. type lists (proto parameters and class interfaces)
        type_list_offsets: Dict[Tuple[str, ...], int] = {}
        begin(ITEM_TYPE_LIST)
        unique_type_lists: List[Tuple[str, ...]] = []
        for proto in protos:
            if proto.parameters and proto.parameters not in unique_type_lists:
                unique_type_lists.append(proto.parameters)
        for builder_class in classes:
            interfaces = tuple(builder_class.interfaces)
            if interfaces and interfaces not in unique_type_lists:
                unique_type_lists.append(interfaces)
        for type_tuple in unique_type_lists:
            payload = struct.pack("<I", len(type_tuple))
            for descriptor in type_tuple:
                payload += struct.pack("<H", interner.type_index(descriptor))
            type_list_offsets[type_tuple] = add(ITEM_TYPE_LIST, payload)

        # 3. encoded arrays (static values and call sites)
        begin(ITEM_ENCODED_ARRAY)
        static_values_offsets: Dict[int, int] = {}
        for builder_class in classes:
            values = _static_values_for(builder_class, interner)
            if values:
                static_values_offsets[id(builder_class)] = add(
                    ITEM_ENCODED_ARRAY, encode_encoded_array(values, interner)
                )
        call_site_offsets: List[int] = []
        for call_site in call_sites:
            call_site_offsets.append(
                add(ITEM_ENCODED_ARRAY, encode_encoded_array(call_site.to_encoded_array(), interner))
            )

        # 4. annotation items / sets / set refs / directories
        annotation_offsets: Dict[Tuple[int, str, Tuple[Any, ...]], int] = {}
        begin(ITEM_ANNOTATION)
        annotation_sets = _collect_annotation_sets(classes)
        for annotation_set in annotation_sets:
            for annotation in annotation_set.annotations:
                key = _annotation_key(annotation)
                if key in annotation_offsets:
                    continue
                payload = bytes([annotation.visibility]) + encode_encoded_annotation(annotation, interner)
                annotation_offsets[key] = add(ITEM_ANNOTATION, payload)

        begin(ITEM_ANNOTATION_SET)
        annotation_set_offsets: Dict[Tuple[Any, ...], int] = {}
        for annotation_set in annotation_sets:
            key = _annotation_set_key(annotation_set)
            if key in annotation_set_offsets:
                continue
            ordered = sorted(annotation_set.annotations, key=lambda a: interner.type_index(a.type))
            payload = struct.pack("<I", len(ordered))
            for annotation in ordered:
                payload += struct.pack("<I", annotation_offsets[_annotation_key(annotation)])
            annotation_set_offsets[key] = add(ITEM_ANNOTATION_SET, payload)

        begin(ITEM_ANNOTATION_SET_REF_LIST)
        param_list_offsets: Dict[Tuple[Any, ...], int] = {}
        for builder_class in classes:
            for method in builder_methods(builder_class):
                param_annotations = method.parameter_annotations
                if not param_annotations:
                    continue
                key = tuple(
                    _annotation_set_key(value) if value else None for value in param_annotations
                )
                if key in param_list_offsets:
                    continue
                payload = struct.pack("<I", len(key))
                for entry in key:
                    payload += struct.pack(
                        "<I", annotation_set_offsets[entry] if entry is not None else 0
                    )
                param_list_offsets[key] = add(ITEM_ANNOTATION_SET_REF_LIST, payload)

        begin(ITEM_ANNOTATIONS_DIRECTORY)
        directory_offsets: Dict[int, int] = {}
        for builder_class in classes:
            payload = self._encode_annotations_directory(
                builder_class, interner, annotation_set_offsets, param_list_offsets
            )
            if payload is not None:
                directory_offsets[id(builder_class)] = add(ITEM_ANNOTATIONS_DIRECTORY, payload)

        # 5. debug info + code items
        begin(ITEM_DEBUG_INFO)
        debug_offsets: Dict[int, int] = {}
        for builder_class in classes:
            for method in builder_methods(builder_class):
                impl = method.implementation
                if impl is None or impl.debug_info is None:
                    continue
                impl.layout()
                payload = encode_debug_info(
                    impl.debug_info, interner.string_index, interner.type_index, impl.code_units
                )
                debug_offsets[id(method)] = add(ITEM_DEBUG_INFO, payload)

        begin(ITEM_CODE)
        code_offsets: Dict[int, int] = {}
        for builder_class in classes:
            for method in builder_methods(builder_class):
                impl = method.implementation
                if impl is None:
                    continue
                code_offsets[id(method)] = add(
                    ITEM_CODE,
                    self._encode_code_item(
                        method, impl, debug_offsets.get(id(method), 0), interner.type_index
                    ),
                )

        # 6. class data
        begin(ITEM_CLASS_DATA)
        class_data_offsets: Dict[int, int] = {}
        for builder_class in classes:
            payload = self._encode_class_data(builder_class, interner, code_offsets)
            if payload is not None:
                class_data_offsets[id(builder_class)] = add(ITEM_CLASS_DATA, payload)

        # 7. map list
        begin(ITEM_MAP_LIST)
        map_offset = len(out)
        map_offsets: Dict[int, int] = dict(section_offsets)
        map_offsets[ITEM_STRING_ID] = header_size
        map_offsets[ITEM_TYPE_ID] = header_size + len(strings) * 4
        map_offsets[ITEM_PROTO_ID] = map_offsets[ITEM_TYPE_ID] + len(types) * 4
        map_offsets[ITEM_FIELD_ID] = map_offsets[ITEM_PROTO_ID] + len(protos) * 12
        map_offsets[ITEM_METHOD_ID] = map_offsets[ITEM_FIELD_ID] + len(fields) * 8
        map_offsets[ITEM_CLASS_DEF] = map_offsets[ITEM_METHOD_ID] + len(methods) * 8
        map_offsets[ITEM_CALL_SITE_ID] = map_offsets[ITEM_CLASS_DEF] + len(classes) * 32
        map_offsets[ITEM_METHOD_HANDLE] = map_offsets[ITEM_CALL_SITE_ID] + len(call_sites) * 4
        map_offsets[ITEM_MAP_LIST] = map_offset
        map_payload = self._build_map_list(
            {
                ITEM_STRING_ID: len(strings),
                ITEM_TYPE_ID: len(types),
                ITEM_PROTO_ID: len(protos),
                ITEM_FIELD_ID: len(fields),
                ITEM_METHOD_ID: len(methods),
                ITEM_CLASS_DEF: len(classes),
                ITEM_CALL_SITE_ID: len(call_sites),
                ITEM_METHOD_HANDLE: len(method_handles),
                ITEM_STRING_DATA: len(strings),
                ITEM_TYPE_LIST: len(unique_type_lists),
                ITEM_ENCODED_ARRAY: len(static_values_offsets) + len(call_site_offsets),
                ITEM_ANNOTATION: len(annotation_offsets),
                ITEM_ANNOTATION_SET: len(annotation_set_offsets),
                ITEM_ANNOTATION_SET_REF_LIST: len(param_list_offsets),
                ITEM_ANNOTATIONS_DIRECTORY: len(directory_offsets),
                ITEM_DEBUG_INFO: len(debug_offsets),
                ITEM_CODE: len(code_offsets),
                ITEM_CLASS_DATA: len(class_data_offsets),
                ITEM_MAP_LIST: 1,
            },
            map_offsets,
        )
        out += map_payload
        data_size = len(out) - index_size
        section_counts[ITEM_MAP_LIST] = 1

        # ------------------------------------------------------------------
        # header and index sections
        # ------------------------------------------------------------------
        header = bytearray(header_size)
        header[0:8] = MAGIC_FOR_VERSION.get(self.builder.version, b"dex\n035\x00")
        struct.pack_into("<I", header, 32, len(out))          # file_size
        struct.pack_into("<I", header, 36, header_size)       # header_size
        struct.pack_into("<I", header, 40, ENDIAN_CONSTANT)   # endian_tag
        struct.pack_into("<I", header, 44, 0)                 # link_size
        struct.pack_into("<I", header, 48, 0)                 # link_off
        struct.pack_into("<I", header, 52, map_offset)        # map_off
        struct.pack_into("<II", header, 56, len(strings), header_size)
        struct.pack_into("<II", header, 64, len(types), header_size + len(strings) * 4)
        struct.pack_into(
            "<II", header, 72, len(protos), header_size + len(strings) * 4 + len(types) * 4
        )
        struct.pack_into(
            "<II",
            header,
            80,
            len(fields),
            header_size + len(strings) * 4 + len(types) * 4 + len(protos) * 12,
        )
        struct.pack_into(
            "<II",
            header,
            88,
            len(methods),
            header_size + len(strings) * 4 + len(types) * 4 + len(protos) * 12 + len(fields) * 8,
        )
        class_def_off = (
            header_size + len(strings) * 4 + len(types) * 4 + len(protos) * 12 + len(fields) * 8
            + len(methods) * 8
        )
        struct.pack_into("<II", header, 96, len(classes), class_def_off)
        if header_size >= HEADER_SIZE_V41:
            # Version 041: data_size/data_off are unused, and this file is a
            # single-entry container until a DexContainer concatenates more.
            struct.pack_into("<II", header, 104, 0, 0)
            struct.pack_into("<II", header, 112, len(out), 0)  # container_size, header_offset
        else:
            struct.pack_into("<II", header, 104, data_size, index_size)
        out[0:header_size] = header

        pos = header_size
        for text in strings:
            struct.pack_into("<I", out, pos, string_offsets[text])
            pos += 4
        for descriptor in types:
            struct.pack_into("<I", out, pos, interner.string_index(descriptor))
            pos += 4
        for proto in protos:
            params_off = type_list_offsets.get(proto.parameters, 0) if proto.parameters else 0
            struct.pack_into(
                "<III",
                out,
                pos,
                interner.string_index(proto.shorty),
                interner.type_index(proto.return_type),
                params_off,
            )
            pos += 12
        for field_ref in fields:
            struct.pack_into(
                "<HHI",
                out,
                pos,
                interner.type_index(field_ref.class_type),
                interner.type_index(field_ref.type),
                interner.string_index(field_ref.name),
            )
            pos += 8
        for method_ref in methods:
            struct.pack_into(
                "<HHI",
                out,
                pos,
                interner.type_index(method_ref.class_type),
                interner.proto_index(method_ref.proto),
                interner.string_index(method_ref.name),
            )
            pos += 8
        for builder_class in classes:
            interfaces_off = type_list_offsets.get(tuple(builder_class.interfaces), 0)
            source_idx = interner.string_index(builder_class.source_file) if builder_class.source_file else 0xFFFFFFFF
            super_idx = interner.type_index(builder_class.superclass) if builder_class.superclass else 0xFFFFFFFF
            struct.pack_into(
                "<IIIIIIII",
                out,
                pos,
                interner.type_index(builder_class.type),
                builder_class.access_flags,
                super_idx,
                interfaces_off,
                source_idx,
                directory_offsets.get(id(builder_class), 0),
                class_data_offsets.get(id(builder_class), 0),
                static_values_offsets.get(id(builder_class), 0),
            )
            pos += 32
        for offset in call_site_offsets:
            struct.pack_into("<I", out, pos, offset)
            pos += 4
        for handle in method_handles:
            if handle.is_field_accessor:
                member = interner.field_index(handle.field)
            else:
                member = interner.method_index(handle.method)
            struct.pack_into("<HHHH", out, pos, handle.handle_type, 0, member, 0)
            pos += 8
        if pos != index_size:
            raise DexWriteError("internal error: index sections end at 0x%x, expected 0x%x" % (pos, index_size))

        return _finalise(out)

    # ------------------------------------------------------------------
    def _encode_code_item(self, method: BuilderMethod, impl: MethodImplementation,
                          debug_info_off: int, type_index=None) -> bytes:
        ins_count = method.ins_count
        if impl.ins_count and impl.ins_count != ins_count:
            ins_count = impl.ins_count
        register_count = impl.register_count
        if register_count < ins_count:
            register_count = ins_count
        outs_count = max(impl.outs_count, compute_outs_size(impl.instructions))
        impl.register_count = register_count
        impl.ins_count = ins_count
        impl.outs_count = outs_count
        return impl.assemble_code_item(debug_info_off, type_index)

    def _encode_class_data(self, builder_class: BuilderClass, interner: _Interner,
                           code_offsets: Dict[int, int]) -> Optional[bytes]:
        static_fields = sorted(
            builder_class.static_fields,
            key=lambda field: interner.field_index(
                FieldRef(builder_class.type, field.type, field.name)
            ),
        )
        instance_fields = sorted(
            builder_class.instance_fields,
            key=lambda field: interner.field_index(
                FieldRef(builder_class.type, field.type, field.name)
            ),
        )
        direct_methods = sorted(
            (m for m in builder_class.methods if _is_direct(m)),
            key=lambda method: interner.method_index(
                MethodRef(builder_class.type, method.proto, method.name)
            ),
        )
        virtual_methods = sorted(
            (m for m in builder_class.methods if not _is_direct(m)),
            key=lambda method: interner.method_index(
                MethodRef(builder_class.type, method.proto, method.name)
            ),
        )
        if not (static_fields or instance_fields or direct_methods or virtual_methods):
            return None
        out = bytearray()
        out += encode_uleb128(len(static_fields))
        out += encode_uleb128(len(instance_fields))
        out += encode_uleb128(len(direct_methods))
        out += encode_uleb128(len(virtual_methods))

        def write_fields(fields: Sequence[Any]) -> None:
            previous = 0
            for field in fields:
                index = interner.field_index(FieldRef(builder_class.type, field.type, field.name))
                out.extend(encode_uleb128(index - previous))
                out.extend(encode_uleb128(field.access_flags))
                previous = index

        def write_methods(methods: Sequence[BuilderMethod]) -> None:
            previous = 0
            for method in methods:
                index = interner.method_index(
                    MethodRef(builder_class.type, method.proto, method.name)
                )
                out.extend(encode_uleb128(index - previous))
                out.extend(encode_uleb128(method.access_flags))
                out.extend(encode_uleb128(code_offsets.get(id(method), 0)))
                previous = index

        write_fields(static_fields)
        write_fields(instance_fields)
        write_methods(direct_methods)
        write_methods(virtual_methods)
        return bytes(out)

    def _encode_annotations_directory(
        self,
        builder_class: BuilderClass,
        interner: _Interner,
        set_offsets: Dict[Tuple[Any, ...], int],
        param_offsets: Dict[Tuple[Any, ...], int],
    ) -> Optional[bytes]:
        class_annotations = builder_class.annotations
        field_entries: List[Tuple[int, int]] = []
        for field in builder_class.fields:
            if field.annotations:
                index = interner.field_index(FieldRef(builder_class.type, field.type, field.name))
                field_entries.append((index, set_offsets[_annotation_set_key(field.annotations)]))
        method_entries: List[Tuple[int, int]] = []
        param_entries: List[Tuple[int, int]] = []
        for method in builder_class.methods:
            if method.annotations:
                index = interner.method_index(
                    MethodRef(builder_class.type, method.proto, method.name)
                )
                method_entries.append((index, set_offsets[_annotation_set_key(method.annotations)]))
            if method.parameter_annotations:
                key = tuple(
                    _annotation_set_key(value) if value else None
                    for value in method.parameter_annotations
                )
                if key in param_offsets:
                    index = interner.method_index(
                        MethodRef(builder_class.type, method.proto, method.name)
                    )
                    param_entries.append((index, param_offsets[key]))
        class_off = set_offsets[_annotation_set_key(class_annotations)] if class_annotations else 0
        if not (class_off or field_entries or method_entries or param_entries):
            return None
        field_entries.sort()
        method_entries.sort()
        param_entries.sort()
        out = bytearray(struct.pack("<IIII", class_off, len(field_entries), len(method_entries), len(param_entries)))
        for index, offset in field_entries:
            out += struct.pack("<II", index, offset)
        for index, offset in method_entries:
            out += struct.pack("<II", index, offset)
        for index, offset in param_entries:
            out += struct.pack("<II", index, offset)
        return bytes(out)

    def _build_map_list(self, counts: Dict[int, int], offsets: Dict[int, int]) -> bytes:
        items: List[Tuple[int, int, int]] = []
        for item_type in _MAP_ORDER:
            if item_type == ITEM_HEADER:
                items.append((ITEM_HEADER, 1, 0))
                continue
            if item_type == ITEM_MAP_LIST:
                items.append((ITEM_MAP_LIST, 1, offsets[ITEM_MAP_LIST]))
                continue
            count = counts.get(item_type, 0)
            offset = offsets.get(item_type, 0)
            if not count or not offset:
                continue
            items.append((item_type, count, offset))
        out = bytearray(struct.pack("<I", len(items)))
        for item_type, count, offset in items:
            out += struct.pack("<HHII", item_type, 0, count, offset)
        return bytes(out)


def builder_methods(builder_class: BuilderClass) -> List[BuilderMethod]:
    """All methods of a builder class (materialising lazy implementations)."""
    return builder_class.methods


def _static_values_for(builder_class: BuilderClass, interner: _Interner) -> List[EncodedValue]:
    """Static values array, ordered by the static fields' final indexes."""
    from .values import PrimitiveValue

    static_fields = sorted(
        (field for field in builder_class.fields if field.is_static),
        key=lambda field: interner.field_index(FieldRef(builder_class.type, field.type, field.name)),
    )
    values = [field.static_value for field in static_fields]
    while values and values[-1] is None:
        values.pop()
    return [value if value is not None else PrimitiveValue.null() for value in values]


def _annotation_key(annotation: Annotation) -> Tuple[Any, ...]:
    return (annotation.visibility, annotation.type, tuple((e.name, e.value) for e in annotation.elements))


def _annotation_set_key(annotation_set: Optional[AnnotationSet]) -> Tuple[Any, ...]:
    if not annotation_set:
        return ()
    return tuple(sorted((_annotation_key(annotation) for annotation in annotation_set.annotations),
                        key=lambda key: (key[1], key[0])))


def _collect_annotation_sets(classes: Sequence[BuilderClass]) -> List[AnnotationSet]:
    sets: List[AnnotationSet] = []
    seen = set()

    def add(annotation_set: Optional[AnnotationSet]) -> None:
        if not annotation_set:
            return
        key = _annotation_set_key(annotation_set)
        if key in seen:
            return
        seen.add(key)
        sets.append(annotation_set)

    for builder_class in classes:
        add(builder_class.annotations)
        for field in builder_class.fields:
            add(field.annotations)
        for method in builder_class.methods:
            add(method.annotations)
            for param_set in method.parameter_annotations:
                add(param_set)
    return sets


class _FrozenPools:
    """Pools sorted as the DEX specification requires."""

    __slots__ = (
        "builder",
        "strings",
        "types",
        "protos",
        "fields",
        "methods",
        "classes",
        "method_handles",
        "call_sites",
        "interner",
        "_maps",
    )

    def __init__(self, builder: DexBuilder) -> None:
        self.builder = builder
        pools = builder.pools
        strings = sorted(pools.strings.items, key=_utf16_key)
        string_order = {text: index for index, text in enumerate(strings)}

        types = sorted(pools.types.items, key=lambda descriptor: string_order[descriptor])
        type_order = {descriptor: index for index, descriptor in enumerate(types)}

        def proto_key(proto: Proto) -> Tuple[Any, ...]:
            return (
                type_order[proto.return_type],
                tuple(type_order[parameter] for parameter in proto.parameters),
            )

        protos = sorted(pools.protos.items, key=proto_key)
        proto_order = {proto: index for index, proto in enumerate(protos)}

        def field_key(ref: FieldRef) -> Tuple[int, int, int]:
            return (
                type_order[ref.class_type],
                string_order[ref.name],
                type_order[ref.type],
            )

        fields = sorted(pools.fields.items, key=field_key)
        field_order = {ref: index for index, ref in enumerate(fields)}

        def method_key(ref: MethodRef) -> Tuple[int, int, int]:
            return (
                type_order[ref.class_type],
                string_order[ref.name],
                proto_order[ref.proto],
            )

        methods = sorted(pools.methods.items, key=method_key)
        method_order = {ref: index for index, ref in enumerate(methods)}

        classes = sorted(builder.classes, key=lambda cls: type_order[cls.type])
        method_handles = sorted(
            pools.method_handles.items,
            key=lambda handle: (
                handle.handle_type,
                type_order[handle.field.class_type] if handle.field else type_order[handle.method.class_type],
                string_order[handle.field.name] if handle.field else string_order[handle.method.name],
            ),
        )
        call_sites = list(pools.call_sites.items)

        self.strings = strings
        self.types = types
        self.protos = protos
        self.fields = fields
        self.methods = methods
        self.classes = classes
        self.method_handles = method_handles
        self.call_sites = call_sites

        self._maps = {
            "strings": [string_order[text] for text in pools.strings.items],
            "types": [type_order[descriptor] for descriptor in pools.types.items],
            "protos": [proto_order[proto] for proto in pools.protos.items],
            "fields": [field_order[ref] for ref in pools.fields.items],
            "methods": [method_order[ref] for ref in pools.methods.items],
            "method_handles": [
                method_handles.index(handle) for handle in pools.method_handles.items
            ],
            "call_sites": list(range(len(call_sites))),
        }
        self.interner = _Interner(
            {
                "strings": strings,
                "types": types,
                "protos": protos,
                "fields": fields,
                "methods": methods,
                "method_handles": method_handles,
                "call_sites": call_sites,
            }
        )

    def index_maps(self) -> Dict[str, List[int]]:
        return self._maps


def _finalise(out: bytearray) -> bytes:
    """Recompute the SHA-1 signature and Adler-32 checksum."""
    signature = hashlib.sha1(memoryview(out)[32:]).digest()
    out[12:32] = signature
    checksum = zlib.adler32(memoryview(out)[12:]) & 0xFFFFFFFF
    struct.pack_into("<I", out, 8, checksum)
    return bytes(out)


class PreservingDexWriter:
    """Rewrites a DEX file without moving any data item.

    Unmodified files round-trip byte-for-byte.  Equal length patches can be
    applied with :meth:`patch_item` before :meth:`write`.
    """

    def __init__(self, dex) -> None:
        self.dex = dex
        self._patches: Dict[int, bytes] = {}

    # ------------------------------------------------------------------
    def patch_item(self, offset: int, data: bytes, expected_length: Optional[int] = None) -> None:
        """Replace the bytes of the data item at ``offset`` (must keep its size)."""
        items = {item_offset: length for _type, item_offset, length in self.dex.iter_data_items()}
        length = items.get(offset)
        if length is None:
            raise DexWriteError("no data item starts at 0x%x" % offset)
        if expected_length is not None and expected_length != length:
            raise DexWriteError(
                "item at 0x%x is %d bytes, caller expected %d" % (offset, length, expected_length)
            )
        if len(data) != length:
            raise DexWriteError(
                "patched item at 0x%x must stay %d bytes but is %d" % (offset, length, len(data))
            )
        self._patches[offset] = data

    def patch_code_instructions(self, code_item_offset: int, insns: bytes) -> None:
        """Replace the instruction stream of a code item in place."""
        buffer = self.dex.buffer
        insns_size = buffer.u4(code_item_offset + 12)
        if len(insns) != insns_size * 2:
            raise DexWriteError(
                "instruction stream for code item 0x%x must stay %d bytes (got %d); "
                "use DexBuilder for size changing edits"
                % (code_item_offset, insns_size * 2, len(insns))
            )
        head = bytes(buffer.data[code_item_offset:code_item_offset + 16])
        tail = self._trailing_code_item_bytes(code_item_offset)
        payload = head + insns + tail
        items = {item_offset: length for _type, item_offset, length in self.dex.iter_data_items()}
        length = items.get(code_item_offset)
        if length is None:
            raise DexWriteError("no code item starts at 0x%x" % code_item_offset)
        if len(payload) != length:
            raise DexWriteError(
                "patched code item 0x%x must stay %d bytes but is %d"
                % (code_item_offset, length, len(payload))
            )
        self._patches[code_item_offset] = payload

    def _trailing_code_item_bytes(self, offset: int) -> bytes:
        """Try/catch bytes that follow the instruction stream of a code item."""
        insns_size = self.dex.buffer.u4(offset + 12)
        tries_size = self.dex.buffer.u2(offset + 6)
        tail_start = offset + 16 + insns_size * 2
        if not tries_size:
            return b""
        if insns_size & 1:
            tail_start += 2
        items = {item_offset: length for _type, item_offset, length in self.dex.iter_data_items()}
        length = items.get(offset, 0)
        return bytes(self.dex.buffer.data[tail_start:offset + length])

    def _apply_implementation_patches(self) -> None:
        """Detect methods edited in memory and stage them as in-place patches.

        Preserve mode copies data items verbatim, which is what makes an
        untouched file byte identical.  A method whose decoded
        :class:`~pydex.code.MethodImplementation` was mutated (instruction
        rewrite, opcode swap, register change...) must still be written out, so
        every already-decoded method is re-encoded and compared against the
        original bytes here.

        Size changing edits cannot be expressed in this layout - they need a
        full rebuild - and raise a :class:`DexWriteError` that says so.
        """
        for class_def in self.dex.classes:
            for method in class_def.methods:
                implementation = method._implementation
                if implementation is None:
                    continue
                code_item = method.code_item()
                if code_item is None or code_item.offset < 0:
                    continue
                try:
                    payload = implementation.assemble_code_item(
                        code_item.debug_info_off, self.dex.types.index_of
                    )
                except Exception as exc:  # noqa: BLE001 - re-raise with method context
                    raise DexWriteError(
                        "cannot re-encode %s for in-place patching: %s"
                        % (method.ref.descriptor, exc)
                    )
                original = code_item.raw
                if original is not None and payload == original:
                    continue
                if len(payload) != len(code_item.raw or payload):
                    raise DexWriteError(
                        "%s changed size (%d -> %d bytes): a layout preserving write "
                        "cannot move code items; rebuild with DexBuilder instead"
                        % (
                            method.ref.descriptor,
                            len(code_item.raw or b""),
                            len(payload),
                        )
                    )
                self._patches[code_item.offset] = payload

    # ------------------------------------------------------------------
    def write(self) -> bytes:
        """Rebuild the DEX, placing every data item at its original offset."""
        dex = self.dex
        header = dex.header
        if header.has_container and (
            header.header_offset
            or header.file_size != header.container_size
            or header.container_size != len(dex.data)
        ):
            raise DexWriteError(
                "logical DEX at 0x%x of a 0x%x byte container cannot be rewritten on its own; "
                "rebuild the whole container" % (header.header_offset, header.container_size)
            )
        total = len(dex.data)
        out = bytearray(total)

        self._apply_implementation_patches()

        # index sections are copied verbatim: same counts and offsets
        index_end = header.index_section_end()
        if not header.has_container:
            index_end = max(index_end, header.data_off)
        out[0:index_end] = dex.data[0:index_end]

        for item_type, offset, length in dex.iter_data_items():
            data = self._patches.get(offset)
            if data is None:
                data = bytes(dex.buffer.data[offset:offset + length])
            out[offset:offset + length] = data

        # keep any padding/unknown bytes that are not part of a known item
        covered = bytearray(total)
        covered[0:index_end] = b"\x01" * index_end
        for _item_type, offset, length in dex.iter_data_items():
            covered[offset:offset + length] = b"\x01" * length
        for index in range(total):
            if not covered[index]:
                out[index] = dex.data[index]

        return _finalise(out)

    def verify_layout(self) -> List[str]:
        """Report data items that would move (should always be empty here)."""
        problems: List[str] = []
        for item_type, offset, length in self.dex.iter_data_items():
            if offset + length > len(self.dex.data):
                problems.append("item 0x%x at 0x%x extends past the file" % (item_type, offset))
        return problems
