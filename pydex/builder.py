"""Mutable DEX model and builder API.

``DexBuilder`` is the "graph" layer: pools with de-duplication, classes with
fields and methods, annotations, static values, method implementations and
call sites.  It can be created from scratch or deep-copied from a parsed
:class:`~pydex.dexfile.DexFile` (implementations are decoded lazily so a large
APK opens instantly), edited, and serialised back with
:class:`~pydex.writer.DexWriter`.

Typical use::

    from pydex import DexBuilder, Instruction, MethodImplementation

    builder = DexBuilder.from_dexfile(DexFile.from_file("classes.dex"))
    cls = builder.get_or_add_class("Lcom/example/Hook;")
    method = cls.add_method("check", "Z", ("Ljava/lang/String;",), access_flags=0x9)
    method.implementation = MethodImplementation(1)
    method.implementation.instructions.extend([
        Instruction.of("const/4", A=0, lit=1),
        Instruction.of("return", A=0),
    ])
    data = builder.to_bytes()
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple, Union

from .classdef import ACCESS_FLAGS, DexClassDef, DexField, DexMethod
from .code import MethodImplementation, compute_outs_size
from .descriptors import build_shorty, parameter_register_count
from .errors import DexWriteError
from .instruction import Instruction
from .opcodes import by_name
from .pools import FieldRef, MethodRef, Proto
from .values import AnnotationSet, CallSite, EncodedValue, MethodHandle, PrimitiveValue

__all__ = [
    "DexBuilder",
    "BuilderClass",
    "BuilderField",
    "BuilderMethod",
    "MutablePool",
    "PoolSet",
]


class MutablePool:
    """An insertion ordered pool with de-duplication."""

    __slots__ = ("_items", "_index", "name")

    def __init__(self, name: str = "pool", items: Optional[Iterable[Any]] = None) -> None:
        self.name = name
        self._items: List[Any] = []
        self._index: Dict[Any, int] = {}
        for item in items or ():
            self.intern(item)

    # ------------------------------------------------------------------
    def intern(self, item: Any) -> int:
        """Return the index of ``item``, adding it if necessary."""
        try:
            return self._index[item]
        except KeyError:
            pass
        if len(self._items) >= 0xFFFFFFFF:
            raise DexWriteError("%s pool overflowed" % self.name)
        index = len(self._items)
        self._items.append(item)
        self._index[item] = index
        return index

    add = intern

    def index_of(self, item: Any) -> Optional[int]:
        return self._index.get(item)

    def require(self, item: Any) -> int:
        index = self._index.get(item)
        if index is None:
            raise KeyError("%r is not present in the %s" % (item, self.name))
        return index

    def remove(self, item: Any) -> None:
        index = self._index.pop(item, None)
        if index is None:
            return
        del self._items[index]
        self._index = {value: pos for pos, value in enumerate(self._items)}

    def clear(self) -> None:
        self._items.clear()
        self._index.clear()

    def __len__(self) -> int:
        return len(self._items)

    def __getitem__(self, index: int) -> Any:
        return self._items[index]

    def __iter__(self) -> Iterator[Any]:
        return iter(self._items)

    def __contains__(self, item: Any) -> bool:
        return item in self._index

    @property
    def items(self) -> List[Any]:
        return self._items

    def to_list(self) -> List[Any]:
        return list(self._items)

    def __repr__(self) -> str:
        return "<MutablePool %s size=%d>" % (self.name, len(self._items))


class PoolSet:
    """The five constant pools plus method handles and call sites."""

    __slots__ = ("strings", "types", "protos", "fields", "methods", "method_handles", "call_sites")

    def __init__(self) -> None:
        self.strings: MutablePool = MutablePool("string")
        self.types: MutablePool = MutablePool("type")
        self.protos: MutablePool = MutablePool("proto")
        self.fields: MutablePool = MutablePool("field")
        self.methods: MutablePool = MutablePool("method")
        self.method_handles: MutablePool = MutablePool("method_handle")
        self.call_sites: MutablePool = MutablePool("call_site")

    def intern_string(self, value: str) -> int:
        return self.strings.intern(value)

    def intern_type(self, descriptor: str) -> int:
        self.strings.intern(descriptor)
        return self.types.intern(descriptor)

    def intern_proto(self, return_type: str, parameters: Sequence[str]) -> int:
        self.intern_type(return_type)
        for parameter in parameters:
            self.intern_type(parameter)
        proto = Proto(build_shorty(return_type, parameters), return_type, tuple(parameters))
        self.strings.intern(proto.shorty)
        return self.protos.intern(proto)

    def intern_proto_object(self, proto: Proto) -> int:
        self.intern_type(proto.return_type)
        for parameter in proto.parameters:
            self.intern_type(parameter)
        self.strings.intern(proto.shorty)
        return self.protos.intern(proto)

    def intern_field(self, class_type: str, name: str, type: str) -> int:
        self.intern_type(class_type)
        self.intern_type(type)
        self.strings.intern(name)
        return self.fields.intern(FieldRef(class_type, type, name))

    def intern_field_ref(self, ref: FieldRef) -> int:
        return self.intern_field(ref.class_type, ref.name, ref.type)

    def intern_method(self, class_type: str, name: str, return_type: str,
                      parameters: Sequence[str]) -> int:
        self.intern_type(class_type)
        for parameter in parameters:
            self.intern_type(parameter)
        self.intern_type(return_type)
        proto = Proto(build_shorty(return_type, parameters), return_type, tuple(parameters))
        # the proto must live in the proto pool as well, otherwise the writer
        # cannot resolve MethodRef.proto to a proto_ids index
        self.intern_proto_object(proto)
        self.strings.intern(name)
        return self.methods.intern(MethodRef(class_type, proto, name))

    def intern_method_ref(self, ref: MethodRef) -> int:
        return self.intern_method(ref.class_type, ref.name, ref.return_type, ref.parameters)

    def __repr__(self) -> str:
        return "<PoolSet strings=%d types=%d protos=%d fields=%d methods=%d>" % (
            len(self.strings),
            len(self.types),
            len(self.protos),
            len(self.fields),
            len(self.methods),
        )


class BuilderField:
    """A mutable field declaration."""

    __slots__ = ("name", "type", "access_flags", "annotations", "static_value", "value")

    def __init__(
        self,
        name: str,
        type: str,
        access_flags: int = 0x1,
        annotations: Optional[AnnotationSet] = None,
        static_value: Optional[EncodedValue] = None,
    ) -> None:
        self.name = name
        self.type = type
        self.access_flags = access_flags
        self.annotations = annotations
        #: initial value for static fields (``encoded_value`` or ``None``)
        self.static_value = static_value
        self.value = static_value  # alias used by some callers

    @property
    def is_static(self) -> bool:
        return bool(self.access_flags & 0x8)

    def __repr__(self) -> str:
        return "<BuilderField %s %s>" % (self.name, self.type)


class BuilderMethod:
    """A mutable method declaration."""

    __slots__ = (
        "name",
        "return_type",
        "parameters",
        "access_flags",
        "annotations",
        "parameter_annotations",
        "_implementation",
        "_source",
    )

    def __init__(
        self,
        name: str,
        return_type: str,
        parameters: Sequence[str] = (),
        access_flags: int = 0x1,
        implementation: Optional[MethodImplementation] = None,
        annotations: Optional[AnnotationSet] = None,
        parameter_annotations: Optional[Sequence[Optional[AnnotationSet]]] = None,
        source: Optional[DexMethod] = None,
    ) -> None:
        self.name = name
        self.return_type = return_type
        self.parameters: Tuple[str, ...] = tuple(parameters)
        self.access_flags = access_flags
        self.annotations = annotations
        self.parameter_annotations: List[Optional[AnnotationSet]] = list(parameter_annotations or ())
        self._implementation = implementation
        self._source = source

    # ------------------------------------------------------------------
    @property
    def implementation(self) -> Optional[MethodImplementation]:
        """The body, decoded from the source dex on first access if needed."""
        if self._implementation is None and self._source is not None:
            self._implementation = self._source.implementation()
            if self._implementation is not None:
                self._implementation.ins_count = self.ins_count
        return self._implementation

    @implementation.setter
    def implementation(self, value: Optional[MethodImplementation]) -> None:
        self._implementation = value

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
    def ins_count(self) -> int:
        """Number of incoming argument registers (``this`` + parameters)."""
        count = parameter_register_count(self.parameters)
        return count if self.is_static else count + 1

    @property
    def proto(self) -> Proto:
        return Proto(build_shorty(self.return_type, self.parameters), self.return_type, self.parameters)

    @property
    def descriptor(self) -> str:
        return "(%s)%s" % ("".join(self.parameters), self.return_type)

    def key(self) -> Tuple[str, str, Tuple[str, ...]]:
        return (self.name, self.return_type, self.parameters)

    def set_body(self, instructions: Sequence[Instruction], register_count: Optional[int] = None,
                 try_blocks: Optional[Sequence[Any]] = None) -> MethodImplementation:
        """Replace the implementation with a flat instruction list."""
        impl = MethodImplementation(register_count if register_count is not None else self.ins_count)
        impl.instructions.extend(instructions)
        if try_blocks:
            impl.try_blocks.extend(try_blocks)
        self._implementation = impl
        self._source = None
        return impl

    def __repr__(self) -> str:
        return "<BuilderMethod %s%s>" % (self.name, self.descriptor)


class BuilderClass:
    """A mutable class definition."""

    __slots__ = (
        "type",
        "access_flags",
        "superclass",
        "interfaces",
        "source_file",
        "fields",
        "methods",
        "annotations",
        "_field_map",
        "_method_map",
    )

    def __init__(
        self,
        type: str,
        access_flags: int = 0x1,
        superclass: Optional[str] = "Ljava/lang/Object;",
        interfaces: Sequence[str] = (),
        source_file: Optional[str] = None,
        annotations: Optional[AnnotationSet] = None,
    ) -> None:
        self.type = type
        self.access_flags = access_flags
        self.superclass = superclass
        self.interfaces: List[str] = list(interfaces)
        self.source_file = source_file
        self.annotations = annotations
        self.fields: List[BuilderField] = []
        self.methods: List[BuilderMethod] = []
        self._field_map: Dict[Tuple[str, str], BuilderField] = {}
        self._method_map: Dict[Tuple[str, str, Tuple[str, ...]], BuilderMethod] = {}

    # ------------------------------------------------------------------
    @property
    def name(self) -> str:
        return self.type

    def add_field(
        self,
        name: str,
        type: str,
        access_flags: int = 0x1,
        annotations: Optional[AnnotationSet] = None,
        static_value: Optional[EncodedValue] = None,
        replace: bool = False,
    ) -> BuilderField:
        """Add (or return the existing) field."""
        key = (name, type)
        existing = self._field_map.get(key)
        if existing is not None:
            if not replace:
                return existing
            existing.access_flags = access_flags
            existing.annotations = annotations
            existing.static_value = static_value
            existing.value = static_value
            return existing
        field = BuilderField(name, type, access_flags, annotations, static_value)
        self.fields.append(field)
        self._field_map[key] = field
        return field

    def add_method(
        self,
        name: str,
        return_type: str = "V",
        parameters: Sequence[str] = (),
        access_flags: int = 0x1,
        implementation: Optional[MethodImplementation] = None,
        annotations: Optional[AnnotationSet] = None,
        parameter_annotations: Optional[Sequence[Optional[AnnotationSet]]] = None,
        replace: bool = False,
    ) -> BuilderMethod:
        """Add (or return the existing) method."""
        key = (name, return_type, tuple(parameters))
        existing = self._method_map.get(key)
        if existing is not None:
            if not replace:
                return existing
            existing.access_flags = access_flags
            existing.annotations = annotations
            existing.parameter_annotations = list(parameter_annotations or ())
            existing.implementation = implementation
            return existing
        method = BuilderMethod(
            name,
            return_type,
            parameters,
            access_flags,
            implementation,
            annotations,
            parameter_annotations,
        )
        self.methods.append(method)
        self._method_map[key] = method
        return method

    def remove_field(self, name: str, type: Optional[str] = None) -> int:
        removed = 0
        for field in list(self.fields):
            if field.name == name and (type is None or field.type == type):
                self.fields.remove(field)
                self._field_map.pop((field.name, field.type), None)
                removed += 1
        return removed

    def remove_method(self, name: str, parameters: Optional[Sequence[str]] = None,
                      return_type: Optional[str] = None) -> int:
        removed = 0
        for method in list(self.methods):
            if method.name != name:
                continue
            if parameters is not None and tuple(parameters) != method.parameters:
                continue
            if return_type is not None and method.return_type != return_type:
                continue
            self.methods.remove(method)
            self._method_map.pop(method.key(), None)
            removed += 1
        return removed

    def find_field(self, name: str, type: Optional[str] = None) -> Optional[BuilderField]:
        if type is not None:
            return self._field_map.get((name, type))
        for field in self.fields:
            if field.name == name:
                return field
        return None

    def find_method(self, name: str, parameters: Optional[Sequence[str]] = None,
                    return_type: Optional[str] = None) -> Optional[BuilderMethod]:
        if parameters is not None and return_type is not None:
            return self._method_map.get((name, return_type, tuple(parameters)))
        for method in self.methods:
            if method.name != name:
                continue
            if parameters is not None and tuple(parameters) != method.parameters:
                continue
            if return_type is not None and method.return_type != return_type:
                continue
            return method
        return None

    @property
    def static_fields(self) -> List[BuilderField]:
        return [field for field in self.fields if field.is_static]

    @property
    def instance_fields(self) -> List[BuilderField]:
        return [field for field in self.fields if not field.is_static]

    @property
    def direct_methods(self) -> List[BuilderMethod]:
        return [method for method in self.methods if _is_direct(method)]

    @property
    def virtual_methods(self) -> List[BuilderMethod]:
        return [method for method in self.methods if not _is_direct(method)]

    def __repr__(self) -> str:
        return "<BuilderClass %s fields=%d methods=%d>" % (self.type, len(self.fields), len(self.methods))


def _is_direct(method: BuilderMethod) -> bool:
    """Direct methods are static, private or constructors."""
    return bool(method.access_flags & (0x8 | 0x2)) or method.name in ("<init>", "<clinit>")


class DexBuilder:
    """A mutable DEX file."""

    def __init__(self, version: int = 35) -> None:
        self.version = version
        self.pools = PoolSet()
        self.classes: List[BuilderClass] = []
        self._class_map: Dict[str, BuilderClass] = {}

    # ------------------------------------------------------------------
    # construction
    # ------------------------------------------------------------------
    @classmethod
    def from_dexfile(cls, dex, copy_classes: bool = True) -> "DexBuilder":
        """Deep copy a parsed :class:`~pydex.dexfile.DexFile` into a builder."""
        builder = cls(dex.header.version)
        pools = builder.pools
        for text in dex.strings:
            pools.strings.intern(text)
        for descriptor in dex.types:
            pools.types.intern(descriptor)
        for proto in dex.protos:
            pools.protos.intern(proto)
        for field in dex.fields:
            pools.fields.intern(field)
        for method in dex.methods:
            pools.methods.intern(method)
        for handle in dex.method_handles:
            pools.method_handles.intern(handle)
        for call_site in dex.call_sites:
            pools.call_sites.intern(call_site)
        if not copy_classes:
            return builder
        for class_def in dex.classes:
            builder._copy_class(class_def)
        return builder

    @classmethod
    def from_file(cls, path: str) -> "DexBuilder":
        from .dexfile import DexFile

        return cls.from_dexfile(DexFile.from_file(path))

    @classmethod
    def from_bytes(cls, data: bytes, name: Optional[str] = None) -> "DexBuilder":
        from .dexfile import DexFile

        return cls.from_dexfile(DexFile(data, name))

    def _copy_class(self, class_def: DexClassDef) -> BuilderClass:
        annotations = class_def.class_annotations()
        target = self.get_or_add_class(
            class_def.class_type,
            access_flags=class_def.access_flags,
            superclass=class_def.superclass,
            interfaces=class_def.interfaces,
            source_file=class_def.source_file,
            annotations=annotations,
        )
        for field in class_def.fields:
            target.add_field(
                field.name,
                field.type,
                field.access_flags,
                annotations=class_def.field_annotations(field),
            )
        # static values are positional; attach them to the static fields in order
        static_values = class_def.static_values
        for index, field in enumerate(class_def.static_fields):
            if index < len(static_values):
                builder_field = target.find_field(field.name, field.type)
                if builder_field is not None:
                    builder_field.static_value = static_values[index]
                    builder_field.value = static_values[index]
        for method in class_def.methods:
            target.add_method(
                method.name,
                method.return_type,
                method.parameters,
                method.access_flags,
                implementation=None,
                annotations=class_def.method_annotations(method),
                parameter_annotations=class_def.parameter_annotations(method),
            )
            builder_method = target.find_method(method.name, method.parameters, method.return_type)
            if builder_method is not None:
                builder_method._source = method
        return target

    # ------------------------------------------------------------------
    # class management
    # ------------------------------------------------------------------
    def add_class(
        self,
        type: str,
        access_flags: int = 0x1,
        superclass: Optional[str] = "Ljava/lang/Object;",
        interfaces: Sequence[str] = (),
        source_file: Optional[str] = None,
        annotations: Optional[AnnotationSet] = None,
    ) -> BuilderClass:
        """Create and register a class (raises if it already exists)."""
        if type in self._class_map:
            raise DexWriteError("class %s already exists" % type)
        return self._register_class(
            BuilderClass(type, access_flags, superclass, interfaces, source_file, annotations)
        )

    def get_or_add_class(self, type: str, **kwargs: Any) -> BuilderClass:
        existing = self._class_map.get(type)
        if existing is not None:
            return existing
        return self.add_class(type, **kwargs)

    def _register_class(self, builder_class: BuilderClass) -> BuilderClass:
        self.classes.append(builder_class)
        self._class_map[builder_class.type] = builder_class
        self.pools.intern_type(builder_class.type)
        if builder_class.superclass:
            self.pools.intern_type(builder_class.superclass)
        for interface in builder_class.interfaces:
            self.pools.intern_type(interface)
        if builder_class.source_file:
            self.pools.intern_string(builder_class.source_file)
        return builder_class

    def remove_class(self, type: str) -> bool:
        builder_class = self._class_map.pop(type, None)
        if builder_class is None:
            return False
        self.classes.remove(builder_class)
        return True

    def get_class(self, type: str) -> Optional[BuilderClass]:
        if type in self._class_map:
            return self._class_map[type]
        if not type.startswith("L"):
            return self._class_map.get("L" + type.replace(".", "/") + ";")
        return None

    def find_method(
        self, class_type: str, name: str, parameters: Optional[Sequence[str]] = None,
        return_type: Optional[str] = None,
    ) -> Optional[BuilderMethod]:
        builder_class = self.get_class(class_type)
        if builder_class is None:
            return None
        return builder_class.find_method(name, parameters, return_type)

    # ------------------------------------------------------------------
    # pool helpers
    # ------------------------------------------------------------------
    def intern_string(self, value: str) -> int:
        return self.pools.intern_string(value)

    def intern_type(self, descriptor: str) -> int:
        return self.pools.intern_type(descriptor)

    def intern_method(self, class_type: str, name: str, return_type: str,
                      parameters: Sequence[str]) -> int:
        return self.pools.intern_method(class_type, name, return_type, parameters)

    def intern_field(self, class_type: str, name: str, type: str) -> int:
        return self.pools.intern_field(class_type, name, type)

    def intern_proto(self, return_type: str, parameters: Sequence[str]) -> int:
        return self.pools.intern_proto(return_type, parameters)

    def intern_proto_object(self, proto: "Proto") -> int:
        return self.pools.intern_proto_object(proto)

    def intern_field_ref(self, ref: "FieldRef") -> int:
        return self.pools.intern_field_ref(ref)

    def intern_method_ref(self, ref: "MethodRef") -> int:
        return self.pools.intern_method_ref(ref)

    # ------------------------------------------------------------------
    # serialisation
    # ------------------------------------------------------------------
    def to_bytes(self) -> bytes:
        from .writer import DexWriter

        return DexWriter.from_builder(self).write()

    def save(self, path: str) -> None:
        with open(path, "wb") as handle:
            handle.write(self.to_bytes())

    # ------------------------------------------------------------------
    def resolver(self) -> "DexFile":  # pragma: no cover - compatibility helper
        from .dexfile import DexFile

        return DexFile(self.to_bytes())

    def summary(self) -> Dict[str, int]:
        return {
            "version": self.version,
            "classes": len(self.classes),
            "strings": len(self.pools.strings),
            "types": len(self.pools.types),
            "protos": len(self.pools.protos),
            "fields": len(self.pools.fields),
            "methods": len(self.pools.methods),
        }

    def __len__(self) -> int:
        return len(self.classes)

    def __iter__(self) -> Iterator[BuilderClass]:
        return iter(self.classes)

    def __repr__(self) -> str:
        return "<DexBuilder version=%d classes=%d strings=%d methods=%d>" % (
            self.version,
            len(self.classes),
            len(self.pools.strings),
            len(self.pools.methods),
        )
