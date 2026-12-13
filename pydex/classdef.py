"""Class definitions, class data, fields and methods.

``DexClassDef`` is the read-only view of a ``class_def_item``; it decodes the
cheap parts (class data, interfaces, source file) eagerly and keeps bytecode,
annotations and static values lazy so opening a big DEX stays fast.

Bytecode is exposed through :meth:`DexMethod.implementation`, which returns a
fully editable :class:`~pydex.code.MethodImplementation` with labels, try/catch
blocks and debug info attached.
"""
from __future__ import annotations

from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from .code import CodeItem, MethodImplementation
from .debug import DebugInfo, parse_debug_info
from .errors import DexParseError
from .leb128 import read_uleb128
from .pools import FieldRef, MethodRef
from .values import (
    AnnotationSet,
    AnnotationsDirectory,
    EncodedValue,
    parse_annotations_directory,
    parse_encoded_array,
)

__all__ = [
    "ACCESS_FLAGS",
    "access_flags_to_string",
    "DexField",
    "DexMethod",
    "DexClassDef",
    "parse_class_data",
]

#: Access flag names, in the order the DEX documentation lists them
ACCESS_FLAGS: Tuple[Tuple[int, str], ...] = (
    (0x00001, "public"),
    (0x00002, "private"),
    (0x00004, "protected"),
    (0x00008, "static"),
    (0x00010, "final"),
    (0x00020, "synchronized"),
    (0x00040, "volatile"),
    (0x00080, "transient"),
    (0x00100, "native"),
    (0x00200, "interface"),
    (0x00400, "abstract"),
    (0x00800, "strictfp"),
    (0x01000, "synthetic"),
    (0x02000, "annotation"),
    (0x04000, "enum"),
    (0x08000, "verified"),
    (0x10000, "constructor"),
    (0x20000, "declared-synchronized"),
)

#: Field specific names for overlapping bits
FIELD_ACCESS_NAMES = {0x40: "volatile", 0x80: "transient"}
METHOD_ACCESS_NAMES = {0x40: "bridge", 0x80: "varargs", 0x20: "synchronized"}


def access_flags_to_string(flags: int, kind: str = "class") -> str:
    """Human readable access flags, e.g. ``public static final``."""
    names: List[str] = []
    for bit, name in ACCESS_FLAGS:
        if not flags & bit:
            continue
        if kind == "field" and bit in FIELD_ACCESS_NAMES:
            name = FIELD_ACCESS_NAMES[bit]
        elif kind == "method" and bit in METHOD_ACCESS_NAMES:
            name = METHOD_ACCESS_NAMES[bit]
        names.append(name)
    return " ".join(names)


class DexField:
    """A field declared by a class (``encoded_field``)."""

    __slots__ = ("field_idx", "access_flags", "dexfile")

    def __init__(self, dexfile: Any, field_idx: int, access_flags: int) -> None:
        self.dexfile = dexfile
        self.field_idx = field_idx
        self.access_flags = access_flags

    @property
    def ref(self) -> FieldRef:
        return self.dexfile.fields.get(self.field_idx)

    @property
    def name(self) -> str:
        return self.ref.name

    @property
    def type(self) -> str:
        return self.ref.type

    @property
    def class_type(self) -> str:
        return self.ref.class_type

    @property
    def is_static(self) -> bool:
        return bool(self.access_flags & 0x8)

    @property
    def access_flags_string(self) -> str:
        return access_flags_to_string(self.access_flags, "field")

    def __repr__(self) -> str:
        return "<DexField %s %s>" % (self.access_flags_string, self.ref.descriptor)


class DexMethod:
    """A method declared by a class (``encoded_method``)."""

    __slots__ = ("method_idx", "access_flags", "code_off", "dexfile", "_code_item", "_implementation")

    def __init__(self, dexfile: Any, method_idx: int, access_flags: int, code_off: int) -> None:
        self.dexfile = dexfile
        self.method_idx = method_idx
        self.access_flags = access_flags
        self.code_off = code_off
        self._code_item: Optional[CodeItem] = None
        self._implementation: Optional[MethodImplementation] = None

    # ------------------------------------------------------------------
    @property
    def ref(self) -> MethodRef:
        return self.dexfile.methods.get(self.method_idx)

    @property
    def name(self) -> str:
        return self.ref.name

    @property
    def proto(self):
        return self.ref.proto

    @property
    def parameters(self) -> Tuple[str, ...]:
        return self.ref.parameters

    @property
    def return_type(self) -> str:
        return self.ref.return_type

    @property
    def class_type(self) -> str:
        return self.ref.class_type

    @property
    def is_static(self) -> bool:
        return bool(self.access_flags & 0x8)

    @property
    def is_abstract(self) -> bool:
        return bool(self.access_flags & 0x400)

    @property
    def is_native(self) -> bool:
        return bool(self.access_flags & 0x100)

    @property
    def is_constructor(self) -> bool:
        return self.name in ("<init>", "<clinit>")

    @property
    def has_code(self) -> bool:
        return self.code_off != 0

    @property
    def access_flags_string(self) -> str:
        return access_flags_to_string(self.access_flags, "method")

    # ------------------------------------------------------------------
    def code_item(self) -> Optional[CodeItem]:
        """The raw ``code_item`` (``None`` for abstract/native methods)."""
        if not self.code_off:
            return None
        if self._code_item is None:
            self._code_item = CodeItem.from_bytes(
                self.dexfile.buffer, self.code_off, len(self.dexfile.buffer)
            )
        return self._code_item

    def implementation(self) -> Optional[MethodImplementation]:
        """A mutable, fully decoded implementation (cached)."""
        if self._implementation is not None:
            return self._implementation
        code_item = self.code_item()
        if code_item is None:
            return None
        debug_info = self.debug_info()
        impl = MethodImplementation.from_code_item(
            code_item,
            resolve_string=lambda idx: self.dexfile.strings.get(idx),
            resolve_type=lambda idx: self.dexfile.types.get(idx),
            debug_info=debug_info,
        )
        self._implementation = impl
        return impl

    def debug_info(self) -> Optional[DebugInfo]:
        code_item = self.code_item()
        if code_item is None or not code_item.debug_info_off:
            return None
        info, _end = parse_debug_info(
            self.dexfile.buffer,
            code_item.debug_info_off,
            lambda idx: self.dexfile.strings.get(idx),
            lambda idx: self.dexfile.types.get(idx),
            len(self.dexfile.buffer),
        )
        return info

    def set_implementation(self, implementation: Optional[MethodImplementation]) -> None:
        """Attach a new implementation (used by the builder/patch layer)."""
        self._implementation = implementation
        if implementation is None:
            self.code_off = 0
            self._code_item = None

    # ------------------------------------------------------------------
    def __repr__(self) -> str:
        return "<DexMethod %s %s>" % (self.access_flags_string, self.ref.descriptor)


def parse_class_data(
    data, offset: int, dexfile: Any, limit: Optional[int] = None
) -> Tuple[List[DexField], List[DexField], List[DexMethod], List[DexMethod], int]:
    """Parse a ``class_data_item``.

    :return: ``(static_fields, instance_fields, direct_methods, virtual_methods,
        end_offset)``
    """
    if limit is None:
        limit = len(data)
    pos = offset
    static_size, pos = read_uleb128(data, pos, limit)
    instance_size, pos = read_uleb128(data, pos, limit)
    direct_size, pos = read_uleb128(data, pos, limit)
    virtual_size, pos = read_uleb128(data, pos, limit)

    def read_fields(count: int, pos: int) -> Tuple[List[DexField], int]:
        fields: List[DexField] = []
        index = 0
        for _ in range(count):
            diff, pos = read_uleb128(data, pos, limit)
            index += diff
            flags, pos = read_uleb128(data, pos, limit)
            fields.append(DexField(dexfile, index, flags))
        return fields, pos

    def read_methods(count: int, pos: int) -> Tuple[List[DexMethod], int]:
        methods: List[DexMethod] = []
        index = 0
        for _ in range(count):
            diff, pos = read_uleb128(data, pos, limit)
            index += diff
            flags, pos = read_uleb128(data, pos, limit)
            code_off, pos = read_uleb128(data, pos, limit)
            methods.append(DexMethod(dexfile, index, flags, code_off))
        return methods, pos

    static_fields, pos = read_fields(static_size, pos)
    instance_fields, pos = read_fields(instance_size, pos)
    direct_methods, pos = read_methods(direct_size, pos)
    virtual_methods, pos = read_methods(virtual_size, pos)
    return static_fields, instance_fields, direct_methods, virtual_methods, pos


class DexClassDef:
    """A parsed ``class_def_item``."""

    __slots__ = (
        "class_idx",
        "access_flags",
        "superclass_idx",
        "interfaces_off",
        "source_file_idx",
        "annotations_off",
        "class_data_off",
        "static_values_off",
        "offset",
        "dexfile",
        "static_fields",
        "instance_fields",
        "direct_methods",
        "virtual_methods",
        "class_data_offset",
        "_annotations",
        "_static_values",
    )

    def __init__(
        self,
        dexfile: Any,
        class_idx: int,
        access_flags: int,
        superclass_idx: int,
        interfaces_off: int,
        source_file_idx: int,
        annotations_off: int,
        class_data_off: int,
        static_values_off: int,
        offset: int = -1,
    ) -> None:
        self.dexfile = dexfile
        self.class_idx = class_idx
        self.access_flags = access_flags
        self.superclass_idx = superclass_idx
        self.interfaces_off = interfaces_off
        self.source_file_idx = source_file_idx
        self.annotations_off = annotations_off
        self.class_data_off = class_data_off
        self.static_values_off = static_values_off
        self.offset = offset
        self.static_fields: List[DexField] = []
        self.instance_fields: List[DexField] = []
        self.direct_methods: List[DexMethod] = []
        self.virtual_methods: List[DexMethod] = []
        self.class_data_offset = 0
        self._annotations: Optional[AnnotationsDirectory] = None
        self._static_values: Optional[List[EncodedValue]] = None
        self._parse_class_data()

    # ------------------------------------------------------------------
    def _parse_class_data(self) -> None:
        if not self.class_data_off:
            return
        limit = len(self.dexfile.buffer)
        self.class_data_offset = self.class_data_off
        (
            self.static_fields,
            self.instance_fields,
            self.direct_methods,
            self.virtual_methods,
            _end,
        ) = parse_class_data(self.dexfile.buffer, self.class_data_off, self.dexfile, limit)

    # ------------------------------------------------------------------
    @property
    def class_type(self) -> str:
        return self.dexfile.types.get(self.class_idx)

    @property
    def superclass(self) -> Optional[str]:
        if self.superclass_idx == 0xFFFFFFFF:
            return None
        return self.dexfile.types.get(self.superclass_idx)

    @property
    def interfaces(self) -> Tuple[str, ...]:
        if not self.interfaces_off:
            return ()
        buffer = self.dexfile.buffer
        size = buffer.u4(self.interfaces_off)
        return tuple(
            self.dexfile.types.get(buffer.u2(self.interfaces_off + 4 + i * 2)) for i in range(size)
        )

    @property
    def source_file(self) -> Optional[str]:
        if self.source_file_idx == 0xFFFFFFFF:
            return None
        return self.dexfile.strings.get(self.source_file_idx)

    @property
    def is_interface(self) -> bool:
        return bool(self.access_flags & 0x200)

    @property
    def is_abstract(self) -> bool:
        return bool(self.access_flags & 0x400)

    @property
    def is_enum(self) -> bool:
        return bool(self.access_flags & 0x4000)

    @property
    def is_annotation(self) -> bool:
        return bool(self.access_flags & 0x2000)

    @property
    def access_flags_string(self) -> str:
        return access_flags_to_string(self.access_flags, "class")

    # ------------------------------------------------------------------
    @property
    def fields(self) -> List[DexField]:
        return self.static_fields + self.instance_fields

    @property
    def methods(self) -> List[DexMethod]:
        return self.direct_methods + self.virtual_methods

    def find_field(self, name: str, type: Optional[str] = None) -> Optional[DexField]:
        for field in self.fields:
            if field.name == name and (type is None or field.type == type):
                return field
        return None

    def find_method(self, name: str, parameters: Optional[Sequence[str]] = None,
                    return_type: Optional[str] = None) -> Optional[DexMethod]:
        for method in self.methods:
            if method.name != name:
                continue
            if parameters is not None and tuple(parameters) != method.parameters:
                continue
            if return_type is not None and method.return_type != return_type:
                continue
            return method
        return None

    def find_method_by_ref(self, ref: MethodRef) -> Optional[DexMethod]:
        for method in self.methods:
            if method.ref == ref:
                return method
        return None

    # ------------------------------------------------------------------
    @property
    def annotations(self) -> Optional[AnnotationsDirectory]:
        if self._annotations is not None:
            return self._annotations
        if not self.annotations_off:
            return None
        self._annotations = parse_annotations_directory(
            self.dexfile.buffer,
            self.annotations_off,
            self.dexfile,
            lambda idx: self.dexfile.fields.get(idx),
            lambda idx: self.dexfile.methods.get(idx),
        )
        return self._annotations

    def class_annotations(self) -> Optional[AnnotationSet]:
        directory = self.annotations
        return directory.class_annotations if directory else None

    def field_annotations(self, field: DexField) -> Optional[AnnotationSet]:
        directory = self.annotations
        if not directory:
            return None
        return directory.field_annotations.get(field.ref)

    def method_annotations(self, method: DexMethod) -> Optional[AnnotationSet]:
        directory = self.annotations
        if not directory:
            return None
        return directory.method_annotations.get(method.ref)

    def parameter_annotations(self, method: DexMethod) -> Optional[List[Optional[AnnotationSet]]]:
        directory = self.annotations
        if not directory:
            return None
        return directory.parameter_annotations.get(method.ref)

    @property
    def static_values(self) -> List[EncodedValue]:
        if self._static_values is not None:
            return self._static_values
        if not self.static_values_off:
            self._static_values = []
            return self._static_values
        values, _end = parse_encoded_array(
            self.dexfile.buffer, self.static_values_off, self.dexfile, len(self.dexfile.buffer)
        )
        self._static_values = values
        return values

    # ------------------------------------------------------------------
    def describe(self) -> str:
        return "%s %s extends %s" % (self.access_flags_string, self.class_type, self.superclass)

    def __repr__(self) -> str:
        return "<DexClassDef %s fields=%d methods=%d>" % (
            self.class_type,
            len(self.static_fields) + len(self.instance_fields),
            len(self.direct_methods) + len(self.virtual_methods),
        )
