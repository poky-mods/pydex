"""The ``DexFile`` aggregate: header, pools, classes, map and integrity checks.

Reading a DEX file is cheap: only the fixed size index tables and the class
definitions (plus their class data) are parsed, everything else - bytecode,
debug info, annotations, static values - is decoded on first access.

The class also exposes the pieces the writer needs:

* :meth:`DexFile.iter_data_items` walks the data section and reports the exact
  byte extent of every item, which is what makes byte-for-byte
  layout-preserving rebuilds possible;
* :meth:`DexFile.verify` performs the integrity checks (magic, checksum,
  SHA-1 signature, section bounds, map consistency, class data ordering,
  branch target validation) and returns a list of :class:`Issue` objects.
"""
from __future__ import annotations

import os
import struct
from typing import Any, Dict, Iterator, List, NamedTuple, Optional, Sequence, Tuple, Union

from .classdef import DexClassDef, DexField, DexMethod, parse_class_data
from .code import CodeItem, MethodImplementation
from .debug import parse_debug_info
from .descriptors import descriptor_to_java
from .errors import DexFormatError, DexParseError, UnsupportedFeatureError, VerificationError
from .header import DexHeader, compute_checksum, compute_signature
from .leb128 import read_uleb128
from .pools import FieldPool, MethodPool, MethodRef, ProtoPool, StringPool, TypePool
from .reader import DexBuffer
from .values import (
    CallSite,
    MethodHandle,
    parse_encoded_annotation,
    parse_encoded_array,
    parse_encoded_value,
)

__all__ = ["DexFile", "MapItem", "Issue", "MAP_ITEM_TYPES", "open_dex"]

# ----------------------------------------------------------------------
# map_list
# ----------------------------------------------------------------------
MAP_ITEM_TYPES: Dict[int, str] = {
    0x0000: "header_item",
    0x0001: "string_id_item",
    0x0002: "type_id_item",
    0x0003: "proto_id_item",
    0x0004: "field_id_item",
    0x0005: "method_id_item",
    0x0006: "class_def_item",
    0x0007: "call_site_id_item",
    0x0008: "method_handle_item",
    0x1000: "map_list",
    0x1001: "type_list",
    0x1002: "annotation_set_ref_list",
    0x1003: "annotation_set_item",
    0x2000: "class_data_item",
    0x2001: "code_item",
    0x2002: "string_data_item",
    0x2003: "debug_info_item",
    0x2004: "annotation_item",
    0x2005: "encoded_array_item",
    0x2006: "annotations_directory_item",
    0xF000: "hiddenapi_class_data_item",
}


class MapItem(NamedTuple):
    """One ``map_item``."""

    type: int
    size: int
    offset: int

    @property
    def name(self) -> str:
        return MAP_ITEM_TYPES.get(self.type, "0x%04x" % self.type)


class Issue(NamedTuple):
    """A problem discovered by :meth:`DexFile.verify`."""

    severity: str  # "error" | "warning"
    message: str
    offset: Optional[int] = None

    def __str__(self) -> str:
        where = (" at 0x%x" % self.offset) if self.offset is not None else ""
        return "[%s] %s%s" % (self.severity, self.message, where)


class DexFile:
    """A parsed DEX file with lazy access to every structure.

    From DEX version 041 on, a physical file may hold several *logical* DEX
    files (a container).  ``header_offset`` selects the logical file to view;
    offsets inside a version 041 file are relative to the container, so every
    pool and data item resolves against the full physical buffer.  Use
    :class:`~pydex.container.DexContainer` to walk all of them.
    """

    # ------------------------------------------------------------------
    def __init__(
        self,
        data: Union[bytes, bytearray, memoryview, DexBuffer],
        name: Optional[str] = None,
        header_offset: int = 0,
    ) -> None:
        if isinstance(data, DexBuffer):
            # Re-base to a 0 based view: offsets inside the parsed file (and in
            # its pools) are absolute container offsets, so the buffer must
            # start where the file starts.
            self.data = bytes(data.data)
            self.buffer = DexBuffer(memoryview(self.data), 0, name or data.name)
        else:
            self.data = bytes(data)
            self.buffer = DexBuffer(memoryview(self.data), 0, name)
        self.name = name or self.buffer.name
        self.header_offset = header_offset
        self.header = DexHeader.from_bytes(self.data, header_offset)
        header = self.header
        self.container_size = header.container_size if header.has_container else len(self.data)
        if header.has_container and len(self.data) < self.container_size:
            raise DexParseError(
                "DEX container is truncated: header expects 0x%x bytes, only 0x%x present"
                % (self.container_size, len(self.data))
            )

        self.strings = StringPool(self.buffer, header.string_ids_size, header.string_ids_off)
        self.types = TypePool(self.buffer, header.type_ids_size, header.type_ids_off, self.strings)
        self.protos = ProtoPool(
            self.buffer, header.proto_ids_size, header.proto_ids_off, self.strings, self.types
        )
        self.fields = FieldPool(
            self.buffer, header.field_ids_size, header.field_ids_off, self.strings, self.types
        )
        self.methods = MethodPool(
            self.buffer,
            header.method_ids_size,
            header.method_ids_off,
            self.strings,
            self.types,
            self.protos,
        )
        self._map_items: Optional[List[MapItem]] = None
        self._classes: Optional[List[DexClassDef]] = None
        self._class_by_type: Optional[Dict[str, DexClassDef]] = None
        self._method_handles: Optional[List[MethodHandle]] = None
        self._call_sites: Optional[List[CallSite]] = None

    # ------------------------------------------------------------------
    # construction
    # ------------------------------------------------------------------
    @classmethod
    def from_file(cls, path: Union[str, "os.PathLike[str]"]) -> "DexFile":
        """Open a DEX file from disk."""
        with open(path, "rb") as handle:
            data = handle.read()
        return cls(data, os.fspath(path))

    @classmethod
    def from_bytes(cls, data: bytes, name: Optional[str] = None) -> "DexFile":
        return cls(data, name)

    # ------------------------------------------------------------------
    # container helpers
    # ------------------------------------------------------------------
    @property
    def is_container(self) -> bool:
        """True when this file uses the version 041 container format."""
        return self.header.has_container

    @property
    def logical_size(self) -> int:
        """Size of this logical file (``file_size``; the physical size before 041)."""
        return self.header.file_size

    def logical_range(self) -> Tuple[int, int]:
        """``(start, end)`` of this logical file inside the container."""
        return self.header.logical_range()

    # ------------------------------------------------------------------
    # resolver interface (used by encoded values and annotations)
    # ------------------------------------------------------------------
    def string(self, index: int) -> str:
        return self.strings.get(index)

    def type(self, index: int) -> str:
        return self.types.get(index)

    def proto(self, index: int):
        return self.protos.get(index)

    def field(self, index: int):
        return self.fields.get(index)

    def method(self, index: int):
        return self.methods.get(index)

    def method_handle(self, index: int) -> MethodHandle:
        return self.method_handles[index]

    # ------------------------------------------------------------------
    # map list
    # ------------------------------------------------------------------
    @property
    def map_items(self) -> List[MapItem]:
        if self._map_items is None:
            self._map_items = self._parse_map()
        return self._map_items

    def _parse_map(self) -> List[MapItem]:
        offset = self.header.map_off
        if not offset:
            return []
        if offset + 4 > len(self.buffer):
            raise DexParseError("map_off 0x%x is outside the file" % offset)
        size = self.buffer.u4(offset)
        if offset + 4 + size * 12 > len(self.buffer):
            raise DexParseError("map_list at 0x%x is truncated (%d entries)" % (offset, size))
        items = []
        for i in range(size):
            pos = offset + 4 + i * 12
            item_type, _unused, item_size, item_off = struct.unpack_from("<HHII", self.buffer.data, pos)
            items.append(MapItem(item_type, item_size, item_off))
        return items

    def map_item_for(self, name: str) -> Optional[MapItem]:
        for item in self.map_items:
            if item.name == name:
                return item
        return None

    # ------------------------------------------------------------------
    # method handles / call sites (DEX 038+)
    # ------------------------------------------------------------------
    @property
    def method_handles(self) -> List[MethodHandle]:
        if self._method_handles is None:
            self._method_handles = []
            item = self.map_item_for("method_handle_item")
            if item is not None:
                for i in range(item.size):
                    pos = item.offset + i * 8
                    handle_type, _unused, member_idx, _unused2 = struct.unpack_from(
                        "<HHHH", self.buffer.data, pos
                    )
                    if handle_type <= MethodHandle.INSTANCE_GET:
                        self._method_handles.append(
                            MethodHandle(handle_type, field=self.fields.get(member_idx))
                        )
                    elif handle_type <= MethodHandle.INVOKE_INTERFACE:
                        self._method_handles.append(
                            MethodHandle(handle_type, method=self.methods.get(member_idx))
                        )
                    else:
                        raise DexParseError("invalid method handle type 0x%x at 0x%x" % (handle_type, pos))
        return self._method_handles

    @property
    def call_sites(self) -> List[CallSite]:
        if self._call_sites is None:
            self._call_sites = []
            item = self.map_item_for("call_site_id_item")
            if item is not None:
                for i in range(item.size):
                    off = self.buffer.u4(item.offset + i * 4)
                    values, _end = parse_encoded_array(self.buffer, off, self, len(self.buffer))
                    self._call_sites.append(CallSite.from_encoded_array(values))
        return self._call_sites

    # ------------------------------------------------------------------
    # classes
    # ------------------------------------------------------------------
    @property
    def classes(self) -> List[DexClassDef]:
        if self._classes is None:
            self._classes = self._parse_classes()
        return self._classes

    def _parse_classes(self) -> List[DexClassDef]:
        header = self.header
        # ``class_defs_size`` is a raw header field and this is a lazy path, so
        # ``verify()`` has not necessarily run yet.  Validate the section before
        # walking it: a crafted count would otherwise spin this loop and grow
        # ``classes`` until ``struct.unpack_from`` raised a bare struct.error.
        if header.class_defs_size and header.class_defs_off + header.class_defs_size * 32 > len(self.buffer):
            raise DexParseError(
                "class_defs section (%d items at 0x%x) extends past the end of the file (0x%x bytes)"
                % (header.class_defs_size, header.class_defs_off, len(self.buffer))
            )
        classes: List[DexClassDef] = []
        for i in range(header.class_defs_size):
            pos = header.class_defs_off + i * 32
            (
                class_idx,
                access_flags,
                superclass_idx,
                interfaces_off,
                source_file_idx,
                annotations_off,
                class_data_off,
                static_values_off,
            ) = struct.unpack_from("<IIIIIIII", self.buffer.data, pos)
            classes.append(
                DexClassDef(
                    self,
                    class_idx,
                    access_flags,
                    superclass_idx,
                    interfaces_off,
                    source_file_idx,
                    annotations_off,
                    class_data_off,
                    static_values_off,
                    pos,
                )
            )
        return classes

    @property
    def class_map(self) -> Dict[str, DexClassDef]:
        if self._class_by_type is None:
            self._class_by_type = {}
            for class_def in self.classes:
                self._class_by_type.setdefault(class_def.class_type, class_def)
        return self._class_by_type

    def get_class(self, descriptor: str) -> Optional[DexClassDef]:
        """Look up a class by descriptor (``Ljava/lang/String;``)."""
        if descriptor.startswith("L") or descriptor.startswith("["):
            return self.class_map.get(descriptor)
        return self.class_map.get("L" + descriptor.replace(".", "/") + ";")

    def find_class(self, name: str) -> Optional[DexClassDef]:
        """Look up a class by descriptor or by Java-style name."""
        return self.get_class(name)

    def classes_in_package(self, package: str) -> List[DexClassDef]:
        prefix = package.replace(".", "/")
        result = []
        for class_def in self.classes:
            class_type = class_def.class_type
            if class_type.startswith("L" + prefix + "/") and "$" not in class_type[len(prefix) + 2:]:
                result.append(class_def)
        return result

    def all_methods(self) -> Iterator[Tuple[DexClassDef, DexMethod]]:
        for class_def in self.classes:
            for method in class_def.methods:
                yield class_def, method

    def all_fields(self) -> Iterator[Tuple[DexClassDef, DexField]]:
        for class_def in self.classes:
            for field in class_def.fields:
                yield class_def, field

    def find_method(self, ref: Union[str, MethodRef]) -> Optional[Tuple[DexClassDef, DexMethod]]:
        """Find the definition of a method given a ``MethodRef`` or descriptor."""
        for class_def in self.classes:
            for method in class_def.methods:
                if isinstance(ref, str):
                    if method.ref.descriptor == ref:
                        return class_def, method
                elif method.ref == ref:
                    return class_def, method
        return None

    # ------------------------------------------------------------------
    # code access
    # ------------------------------------------------------------------
    def get_code_item(self, method: DexMethod) -> Optional[CodeItem]:
        return method.code_item()

    def get_implementation(self, method: DexMethod) -> Optional[MethodImplementation]:
        return method.implementation()

    # ------------------------------------------------------------------
    # data item scanning (used by the layout preserving writer)
    # ------------------------------------------------------------------
    def iter_data_items(self) -> Iterator[Tuple[int, int, int]]:
        """Yield ``(map_type, offset, length)`` for every item in the data area.

        Items are produced in file order.  Unknown section types are skipped,
        which lets the scanner work on files with vendor specific sections.
        """
        items: List[Tuple[int, int, int]] = []
        if self.header.has_container:
            # Version 041 has no data_off; items may start right after the
            # header, and a container may share payloads with other logical
            # files, so the search window is the whole container.
            start = self.header.header_offset + self.header.header_size
            end = self.container_size
        else:
            start = self.header.data_off
            end = len(self.data)
        for map_item in self.map_items:
            if map_item.offset < start or map_item.offset >= end:
                continue
            offset = map_item.offset
            for _ in range(map_item.size):
                length = self._item_length(map_item.type, offset)
                if length <= 0:
                    break
                items.append((map_item.type, offset, length))
                offset += length
                offset = _align_for_item(map_item.type, offset)
        items.sort(key=lambda entry: entry[1])
        for entry in items:
            yield entry

    def _item_length(self, item_type: int, offset: int) -> int:
        buffer = self.buffer
        if item_type == 0x2002:  # string_data_item
            _size, pos = buffer.uleb128(offset)
            _text, end = buffer.mutf8(pos)
            return end - offset
        if item_type == 0x1001:  # type_list
            count = buffer.u4(offset)
            return 4 + count * 2
        if item_type in (0x1002, 0x1003):  # annotation_set_ref_list / annotation_set_item
            count = buffer.u4(offset)
            return 4 + count * 4
        if item_type == 0x2000:  # class_data_item
            return class_data_length(buffer, offset)
        if item_type == 0x2001:  # code_item
            return len(CodeItem.from_bytes(buffer, offset, len(buffer)).raw or b"")
        if item_type == 0x2003:  # debug_info_item
            _info, end = parse_debug_info(
                buffer,
                offset,
                lambda idx: self.strings.get(idx),
                lambda idx: self.types.get(idx),
                len(buffer),
            )
            return end - offset
        if item_type == 0x2004:  # annotation_item
            _annotation, end = parse_encoded_annotation(buffer, offset + 1, self, len(buffer))
            return end - offset
        if item_type == 0x2005:  # encoded_array_item
            _values, end = parse_encoded_array(buffer, offset, self, len(buffer))
            return end - offset
        if item_type == 0x2006:  # annotations_directory_item
            class_off, fields, methods, params = struct.unpack_from("<IIII", buffer.data, offset)
            return 16 + 8 * (fields + methods + params)
        if item_type == 0x1000:  # map_list
            count = buffer.u4(offset)
            return 4 + count * 12
        if item_type == 0xF000:  # hiddenapi_class_data_item (Android 10+)
            return _hiddenapi_length(buffer, offset)
        return 0

    # ------------------------------------------------------------------
    # integrity
    # ------------------------------------------------------------------
    def _integrity_bytes(self) -> bytes:
        """The bytes covered by checksum/signature.

        A version 041 container shares data between logical files, but ART
        still hashes each logical file on its own: ``file_size`` bytes starting
        at its header.
        """
        if self.header.has_container:
            start, end = self.header.logical_range()
            return self.data[start:end]
        return self.data

    def checksum_ok(self) -> bool:
        return compute_checksum(self._integrity_bytes()) == self.header.checksum

    def signature_ok(self) -> bool:
        return compute_signature(self._integrity_bytes()) == self.header.signature

    def verify(self, deep: bool = True) -> List[Issue]:
        """Validate the file; returns a list of problems (empty means valid)."""
        issues: List[Issue] = []
        try:
            self.header.validate_layout(len(self.data))
        except VerificationError as exc:
            issues.append(Issue("error", str(exc)))

        if self.header.has_container and (self.header.data_off or self.header.data_size):
            issues.append(
                Issue(
                    "warning",
                    "data_size/data_off are unused in DEX %s (0x%x/0x%x)"
                    % (self.header.version_string, self.header.data_size, self.header.data_off),
                    104,
                )
            )

        if not self.checksum_ok():
            issues.append(Issue("error", "checksum mismatch (header 0x%08x)" % self.header.checksum, 8))
        if not self.signature_ok():
            issues.append(Issue("error", "SHA-1 signature mismatch", 12))

        # pools must stay inside their sections
        try:
            for pool in (self.strings, self.types, self.protos, self.fields, self.methods):
                for index in range(len(pool)):
                    pool.get(index)
        except (DexParseError, IndexError) as exc:
            issues.append(Issue("error", "constant pool error: %s" % exc))

        # map list must reference the header sections
        try:
            expected = {
                "string_id_item": self.header.string_ids_size,
                "type_id_item": self.header.type_ids_size,
                "proto_id_item": self.header.proto_ids_size,
                "field_id_item": self.header.field_ids_size,
                "method_id_item": self.header.method_ids_size,
                "class_def_item": self.header.class_defs_size,
            }
            for name, size in expected.items():
                item = self.map_item_for(name)
                if item is None:
                    issues.append(Issue("warning", "map_list is missing %s" % name))
                elif item.size != size:
                    issues.append(
                        Issue(
                            "error",
                            "map_list %s size %d does not match header (%d)" % (name, item.size, size),
                            item.offset,
                        )
                    )
        except DexParseError as exc:
            issues.append(Issue("error", "map_list error: %s" % exc))

        # classes
        for class_def in self.classes:
            try:
                class_type = class_def.class_type
            except (DexParseError, IndexError) as exc:
                issues.append(Issue("error", "class_def: %s" % exc, class_def.offset))
                continue
            indices = [f.field_idx for f in class_def.static_fields]
            if indices != sorted(indices):
                issues.append(Issue("error", "%s: static fields are not sorted by index" % class_type))
            indices = [f.field_idx for f in class_def.instance_fields]
            if indices != sorted(indices):
                issues.append(Issue("error", "%s: instance fields are not sorted by index" % class_type))
            indices = [m.method_idx for m in class_def.direct_methods]
            if indices != sorted(indices):
                issues.append(Issue("error", "%s: direct methods are not sorted by index" % class_type))
            indices = [m.method_idx for m in class_def.virtual_methods]
            if indices != sorted(indices):
                issues.append(Issue("error", "%s: virtual methods are not sorted by index" % class_type))
            for method in class_def.methods:
                if not method.code_off:
                    continue
                try:
                    code_item = method.code_item()
                except DexParseError as exc:
                    issues.append(
                        Issue("error", "%s: bad code item: %s" % (method.ref.descriptor, exc), method.code_off)
                    )
                    continue
                if code_item is None:
                    continue
                if deep:
                    issues.extend(self._verify_code_item(method, code_item))
        return issues

    def _verify_code_item(self, method: DexMethod, code_item: CodeItem) -> List[Issue]:
        issues: List[Issue] = []
        try:
            impl = MethodImplementation.from_code_item(
                code_item,
                resolve_string=lambda idx: self.strings.get(idx),
                resolve_type=lambda idx: self.types.get(idx),
            )
        except Exception as exc:  # noqa: BLE001 - verification must not raise
            issues.append(
                Issue("error", "%s: cannot decode bytecode: %s" % (method.ref.descriptor, exc), method.code_off)
            )
            return issues
        # branch targets must land on instruction boundaries
        addresses = {instruction.address for instruction in impl.instructions if not instruction.is_payload}
        addresses.add(impl.code_units)
        payload_addresses = {instruction.address for instruction in impl.instructions if instruction.is_payload}
        for instruction in impl.instructions:
            label = instruction.target_label
            if label is None:
                continue
            if instruction.format.name == "Format31t":
                if label.position not in payload_addresses:
                    issues.append(
                        Issue(
                            "error",
                            "%s: payload reference at 0x%x targets 0x%x which is not a payload"
                            % (method.ref.descriptor, instruction.address, label.position),
                            method.code_off,
                        )
                    )
                continue
            if label.position not in addresses:
                issues.append(
                    Issue(
                        "error",
                        "%s: branch at 0x%x targets 0x%x which is not an instruction"
                        % (method.ref.descriptor, instruction.address, label.position),
                        method.code_off,
                    )
                )
        for block in impl.try_blocks:
            if block.end_address > impl.code_units:
                issues.append(
                    Issue(
                        "error",
                        "%s: try block 0x%x-0x%x exceeds the method body"
                        % (method.ref.descriptor, block.start_address, block.end_address),
                        method.code_off,
                    )
                )
        return issues

    def is_valid(self, deep: bool = False) -> bool:
        return not [issue for issue in self.verify(deep) if issue.severity == "error"]

    # ------------------------------------------------------------------
    # output helpers
    # ------------------------------------------------------------------
    def to_bytes(self, preserve_layout: bool = True) -> bytes:
        """Serialise the file.

        :param preserve_layout: keep every data item at its original offset
            (byte identical output when nothing changed) instead of doing a
            full canonical rebuild.
        """
        from .writer import DexWriter, PreservingDexWriter

        if preserve_layout:
            header = self.header
            if header.has_container and (header.header_offset or header.container_size != header.file_size):
                raise UnsupportedFeatureError(
                    "cannot write one logical DEX out of a version 041 container on its own "
                    "(header_offset=0x%x, file_size=0x%x of container 0x%x); "
                    "rebuild the whole container instead"
                    % (header.header_offset, header.file_size, header.container_size)
                )
            return PreservingDexWriter(self).write()
        from .builder import DexBuilder

        return DexWriter.from_builder(DexBuilder.from_dexfile(self)).write()

    def save(self, path: str, preserve_layout: bool = True) -> None:
        data = self.to_bytes(preserve_layout=preserve_layout)
        with open(path, "wb") as handle:
            handle.write(data)

    # ------------------------------------------------------------------
    def summary(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.header.version,
            "file_size": len(self.data),
            "container_size": self.container_size,
            "header_offset": self.header.header_offset,
            "strings": len(self.strings),
            "types": len(self.types),
            "protos": len(self.protos),
            "fields": len(self.fields),
            "methods": len(self.methods),
            "classes": len(self.classes),
            "method_handles": len(self.method_handles),
            "call_sites": len(self.call_sites),
        }

    def __len__(self) -> int:
        return len(self.data)

    def __repr__(self) -> str:
        return "<DexFile %s version=%s classes=%d methods=%d>" % (
            self.name or "<memory>",
            self.header.version_string,
            len(self.classes),
            len(self.methods),
        )


# ----------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------
_ALIGNMENT: Dict[int, int] = {
    0x1001: 4,  # type_list
    0x1002: 4,  # annotation_set_ref_list
    0x1003: 4,  # annotation_set_item
    0x2001: 4,  # code_item
    0x2006: 4,  # annotations_directory_item
    0x1000: 4,  # map_list
}


def _align_for_item(item_type: int, offset: int) -> int:
    alignment = _ALIGNMENT.get(item_type, 1)
    remainder = offset % alignment
    return offset if remainder == 0 else offset + (alignment - remainder)


def class_data_length(buffer: DexBuffer, offset: int) -> int:
    """Byte length of a ``class_data_item`` starting at ``offset``."""
    limit = len(buffer)
    pos = offset
    counts = []
    for _ in range(4):
        value, pos = read_uleb128(buffer.data, pos, limit)
        counts.append(value)
    static_size, instance_size, direct_size, virtual_size = counts
    for _ in range(static_size + instance_size):
        _diff, pos = read_uleb128(buffer.data, pos, limit)
        _flags, pos = read_uleb128(buffer.data, pos, limit)
    for _ in range(direct_size + virtual_size):
        _diff, pos = read_uleb128(buffer.data, pos, limit)
        _flags, pos = read_uleb128(buffer.data, pos, limit)
        _code_off, pos = read_uleb128(buffer.data, pos, limit)
    return pos - offset


def _hiddenapi_length(buffer: DexBuffer, offset: int) -> int:
    """Length of a ``hiddenapi_class_data_item`` (Android 10+)."""
    size, pos = buffer.uleb128(offset)
    # each entry is two uleb128 values (offsets into the flags arrays)
    data_start = pos
    for _ in range(size):
        _a, data_start = buffer.uleb128(data_start)
        _b, data_start = buffer.uleb128(data_start)
    return data_start - offset


def open_dex(path: Union[str, "os.PathLike[str]", bytes], name: Optional[str] = None) -> DexFile:
    """Open a DEX file from a path or raw bytes."""
    if isinstance(path, (bytes, bytearray, memoryview)):
        return DexFile(path, name)
    return DexFile.from_file(path)
