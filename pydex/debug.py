"""DEX debug information: parsing and canonical re-encoding.

The debug info state machine is defined by the Dalvik ``debug_info_item``
format.  Items are stored here as resolved Python objects (strings instead of
pool indexes) so they can survive pool rebuilds and bytecode edits.

Everything follows the reference implementation
(``dexlib2`` ``DexBackedDebugInfoItem`` / baksmali's ``DebugWriter``):

===== =====================================
op    meaning
===== =====================================
0x00  DBG_END_SEQUENCE
0x01  DBG_ADVANCE_PC        uleb128 addr_diff
0x02  DBG_ADVANCE_LINE      sleb128 line_diff
0x03  DBG_START_LOCAL       uleb reg, uleb name_idx+1, uleb type_idx+1
0x04  DBG_START_LOCAL_EXT   ... + uleb sig_idx+1
0x05  DBG_END_LOCAL         uleb reg
0x06  DBG_RESTART_LOCAL     uleb reg
0x07  DBG_SET_PROLOGUE_END
0x08  DBG_SET_EPILOGUE_BEGIN
0x09  DBG_SET_FILE          uleb name_idx+1
0x0a+ special: line/address advance in one byte
===== =====================================
"""
from __future__ import annotations

from typing import Callable, List, Optional, Sequence, Tuple

from .errors import DexParseError, DexWriteError
from .leb128 import encode_sleb128, encode_uleb128, read_sleb128, read_uleb128, uleb128_size

__all__ = [
    "DebugInfo",
    "DebugItem",
    "LineNumber",
    "StartLocal",
    "EndLocal",
    "RestartLocal",
    "SetSourceFile",
    "PrologueEnd",
    "EpilogueBegin",
    "parse_debug_info",
    "encode_debug_info",
    "DBG_END_SEQUENCE",
    "DBG_ADVANCE_PC",
    "DBG_ADVANCE_LINE",
    "DBG_START_LOCAL",
    "DBG_START_LOCAL_EXTENDED",
    "DBG_END_LOCAL",
    "DBG_RESTART_LOCAL",
    "DBG_SET_PROLOGUE_END",
    "DBG_SET_EPILOGUE_BEGIN",
    "DBG_SET_FILE",
    "DBG_FIRST_SPECIAL",
    "DBG_LINE_BASE",
    "DBG_LINE_RANGE",
]

DBG_END_SEQUENCE = 0x00
DBG_ADVANCE_PC = 0x01
DBG_ADVANCE_LINE = 0x02
DBG_START_LOCAL = 0x03
DBG_START_LOCAL_EXTENDED = 0x04
DBG_END_LOCAL = 0x05
DBG_RESTART_LOCAL = 0x06
DBG_SET_PROLOGUE_END = 0x07
DBG_SET_EPILOGUE_BEGIN = 0x08
DBG_SET_FILE = 0x09
DBG_FIRST_SPECIAL = 0x0A
DBG_LINE_BASE = -4
DBG_LINE_RANGE = 15

_NO_INDEX = -1


class DebugItem:
    """Base class for debug items; ``address`` is a code unit address."""

    __slots__ = ("address", "location_index")

    #: :data:`pydex.debug.DBG_*` opcode this item encodes to (or 0 for specials)
    opcode = 0

    def __init__(self, address: int = 0, location_index: Optional[int] = None) -> None:
        self.address = address
        self.location_index = location_index

    def __repr__(self) -> str:
        return "<%s @0x%x>" % (type(self).__name__, self.address)

    def __eq__(self, other: object) -> bool:
        return type(self) is type(other) and self.__dict__ == other.__dict__


class LineNumber(DebugItem):
    """``DBG_*``: a new source line starts at ``address``."""

    __slots__ = ("line",)

    def __init__(self, line: int, address: int = 0, location_index: Optional[int] = None) -> None:
        super().__init__(address, location_index)
        self.line = line

    def __repr__(self) -> str:
        return "<LineNumber line=%d @0x%x>" % (self.line, self.address)


class StartLocal(DebugItem):
    """A local variable becomes live in register ``register``."""

    __slots__ = ("register", "name", "type", "signature")

    def __init__(
        self,
        register: int,
        name: Optional[str] = None,
        type: Optional[str] = None,
        signature: Optional[str] = None,
        address: int = 0,
        location_index: Optional[int] = None,
    ) -> None:
        super().__init__(address, location_index)
        self.register = register
        self.name = name
        self.type = type
        self.signature = signature

    @property
    def is_extended(self) -> bool:
        return self.signature is not None

    def __repr__(self) -> str:
        return "<StartLocal v%d %r %r @0x%x>" % (self.register, self.name, self.type, self.address)


class EndLocal(DebugItem):
    __slots__ = ("register",)

    def __init__(self, register: int, address: int = 0, location_index: Optional[int] = None) -> None:
        super().__init__(address, location_index)
        self.register = register

    def __repr__(self) -> str:
        return "<EndLocal v%d @0x%x>" % (self.register, self.address)


class RestartLocal(DebugItem):
    __slots__ = ("register",)

    def __init__(self, register: int, address: int = 0, location_index: Optional[int] = None) -> None:
        super().__init__(address, location_index)
        self.register = register

    def __repr__(self) -> str:
        return "<RestartLocal v%d @0x%x>" % (self.register, self.address)


class SetSourceFile(DebugItem):
    __slots__ = ("name",)

    def __init__(self, name: str, address: int = 0, location_index: Optional[int] = None) -> None:
        super().__init__(address, location_index)
        self.name = name

    def __repr__(self) -> str:
        return "<SetSourceFile %r @0x%x>" % (self.name, self.address)


class PrologueEnd(DebugItem):
    __slots__ = ()

    def __repr__(self) -> str:
        return "<PrologueEnd @0x%x>" % self.address


class EpilogueBegin(DebugItem):
    __slots__ = ()

    def __repr__(self) -> str:
        return "<EpilogueBegin @0x%x>" % self.address


class DebugInfo:
    """A full ``debug_info_item``: line start, parameter names and item list."""

    __slots__ = ("line_start", "parameter_names", "items")

    def __init__(
        self,
        line_start: int = 0,
        parameter_names: Optional[Sequence[Optional[str]]] = None,
        items: Optional[Sequence[DebugItem]] = None,
    ) -> None:
        self.line_start = line_start
        self.parameter_names: List[Optional[str]] = list(parameter_names or ())
        self.items: List[DebugItem] = list(items or ())

    # -- convenience ------------------------------------------------------
    def add(self, item: DebugItem) -> DebugItem:
        self.items.append(item)
        return item

    def line_numbers(self) -> List[LineNumber]:
        return [item for item in self.items if isinstance(item, LineNumber)]

    def visible_items(self, last_instruction_address: int) -> List[DebugItem]:
        """Items dexlib2 exposes for a method ending at ``last_instruction_address``.

        ``debug_info_item`` may legally contain events for addresses past the end
        of the code (long dead code, obfuscated sequences).  dexlib2's
        ``DebugInfo`` iterator stops as soon as the code address exceeds the
        address of the method's *last instruction*, so callers that want the same
        view filter through this method.  :attr:`items` keeps everything, which
        is what a byte-exact re-encoding needs.
        """
        visible: List[DebugItem] = []
        for item in self.items:
            if item.address > last_instruction_address:
                break
            visible.append(item)
        return visible

    def line_for_address(self, address: int) -> Optional[int]:
        current = None
        for item in self.items:
            if isinstance(item, LineNumber):
                if item.address > address:
                    break
                current = item.line
        return current

    def to_bytes(
        self,
        string_index: Callable[[str], int],
        type_index: Callable[[str], int],
        code_units: Optional[int] = None,
    ) -> bytes:
        return encode_debug_info(self, string_index, type_index, code_units)

    def __repr__(self) -> str:
        return "<DebugInfo line_start=%d params=%d items=%d>" % (
            self.line_start,
            len(self.parameter_names),
            len(self.items),
        )


# ----------------------------------------------------------------------
# parsing
# ----------------------------------------------------------------------
def parse_debug_info(
    data: bytes,
    offset: int,
    resolve_string: Callable[[int], str],
    resolve_type: Callable[[int], str],
    limit: Optional[int] = None,
) -> Tuple[DebugInfo, int]:
    """Parse a ``debug_info_item`` at ``offset``.

    :return: ``(DebugInfo, end_offset)``
    """
    if limit is None:
        limit = len(data)
    if not isinstance(data, (bytes, bytearray, memoryview)):
        data = data.data
    pos = offset
    line_start, pos = read_uleb128(data, pos, limit)
    parameters_size, pos = read_uleb128(data, pos, limit)
    parameter_names: List[Optional[str]] = []
    for _ in range(parameters_size):
        idx, pos = read_uleb128(data, pos, limit)
        parameter_names.append(resolve_string(idx - 1) if idx else None)

    info = DebugInfo(line_start, parameter_names, [])
    address = 0
    line = line_start
    while True:
        if pos >= limit:
            raise DexParseError("debug info at 0x%x is not terminated" % offset, None)
        opcode = data[pos]
        pos += 1
        if opcode == DBG_END_SEQUENCE:
            break
        if opcode == DBG_ADVANCE_PC:
            diff, pos = read_uleb128(data, pos, limit)
            address += diff
        elif opcode == DBG_ADVANCE_LINE:
            diff, pos = read_sleb128(data, pos, limit)
            line += diff
        elif opcode in (DBG_START_LOCAL, DBG_START_LOCAL_EXTENDED):
            register, pos = read_uleb128(data, pos, limit)
            name_idx, pos = read_uleb128(data, pos, limit)
            type_idx, pos = read_uleb128(data, pos, limit)
            signature = None
            if opcode == DBG_START_LOCAL_EXTENDED:
                sig_idx, pos = read_uleb128(data, pos, limit)
                signature = resolve_string(sig_idx - 1) if sig_idx else None
            info.items.append(
                StartLocal(
                    register,
                    resolve_string(name_idx - 1) if name_idx else None,
                    resolve_type(type_idx - 1) if type_idx else None,
                    signature,
                    address,
                )
            )
        elif opcode == DBG_END_LOCAL:
            register, pos = read_uleb128(data, pos, limit)
            info.items.append(EndLocal(register, address))
        elif opcode == DBG_RESTART_LOCAL:
            register, pos = read_uleb128(data, pos, limit)
            info.items.append(RestartLocal(register, address))
        elif opcode == DBG_SET_PROLOGUE_END:
            info.items.append(PrologueEnd(address))
        elif opcode == DBG_SET_EPILOGUE_BEGIN:
            info.items.append(EpilogueBegin(address))
        elif opcode == DBG_SET_FILE:
            name_idx, pos = read_uleb128(data, pos, limit)
            info.items.append(SetSourceFile(resolve_string(name_idx - 1) if name_idx else None, address))
        else:
            adjusted = opcode - DBG_FIRST_SPECIAL
            line += DBG_LINE_BASE + (adjusted % DBG_LINE_RANGE)
            address += adjusted // DBG_LINE_RANGE
            info.items.append(LineNumber(line, address))
    return info, pos


# ----------------------------------------------------------------------
# encoding
# ----------------------------------------------------------------------
def encode_debug_info(
    info: DebugInfo,
    string_index: Callable[[str], int],
    type_index: Callable[[str], int],
    code_units: Optional[int] = None,
) -> bytes:
    """Encode a :class:`DebugInfo` into ``debug_info_item`` bytes.

    This is a direct port of dexlib2's ``DebugWriter``: items are emitted in the
    order they appear in ``info.items`` (debug items are ordered by construction,
    and reordering them changes the meaning of ``start_local``/``end_local``), and
    position entries use exactly the same advance thresholds, so a decoded body
    re-encodes to the bytes a smali/dx style writer would produce.

    ``code_units`` is accepted for API symmetry with the writer, which passes the
    method size; items are not clamped, because a ``debug_info_item`` is allowed
    to describe addresses past the end of the code (dexlib2 keeps them too).
    """
    out = bytearray()
    out += encode_uleb128(info.line_start)
    out += encode_uleb128(len(info.parameter_names))
    for name in info.parameter_names:
        out += encode_uleb128(string_index(name) + 1 if name is not None else 0)

    writer = _DebugItemWriter(out)
    writer.reset(info.line_start)

    def optional_string(value: Optional[str]) -> int:
        return string_index(value) + 1 if value is not None else 0

    def optional_type(value: Optional[str]) -> int:
        return type_index(value) + 1 if value is not None else 0

    for item in info.items:
        if isinstance(item, LineNumber):
            writer.write_line_number(item.address, item.line)
        elif isinstance(item, StartLocal):
            writer.write_advance_pc(item.address)
            if item.signature is not None:
                out.append(DBG_START_LOCAL_EXTENDED)
                out += encode_uleb128(item.register)
                out += encode_uleb128(optional_string(item.name))
                out += encode_uleb128(optional_type(item.type))
                out += encode_uleb128(string_index(item.signature) + 1)
            else:
                out.append(DBG_START_LOCAL)
                out += encode_uleb128(item.register)
                out += encode_uleb128(optional_string(item.name))
                out += encode_uleb128(optional_type(item.type))
        elif isinstance(item, EndLocal):
            writer.write_advance_pc(item.address)
            out.append(DBG_END_LOCAL)
            out += encode_uleb128(item.register)
        elif isinstance(item, RestartLocal):
            writer.write_advance_pc(item.address)
            out.append(DBG_RESTART_LOCAL)
            out += encode_uleb128(item.register)
        elif isinstance(item, SetSourceFile):
            writer.write_advance_pc(item.address)
            out.append(DBG_SET_FILE)
            out += encode_uleb128(optional_string(item.name))
        elif isinstance(item, PrologueEnd):
            writer.write_advance_pc(item.address)
            out.append(DBG_SET_PROLOGUE_END)
        elif isinstance(item, EpilogueBegin):
            writer.write_advance_pc(item.address)
            out.append(DBG_SET_EPILOGUE_BEGIN)
        else:  # pragma: no cover - defensive
            raise DexWriteError("unknown debug item %r" % (item,))
    out.append(DBG_END_SEQUENCE)
    return bytes(out)


class _DebugItemWriter:
    """Address/line bookkeeping for debug item encoding (dexlib2 ``DebugWriter``)."""

    __slots__ = ("out", "address", "line")

    def __init__(self, out: bytearray) -> None:
        self.out = out
        self.address = 0
        self.line = 0

    def reset(self, line_start: int) -> None:
        self.address = 0
        self.line = line_start

    def write_advance_pc(self, address: int) -> None:
        delta = address - self.address
        if delta > 0:
            self.out.append(DBG_ADVANCE_PC)
            self.out += encode_uleb128(delta)
            self.address = address

    def write_advance_line(self, line: int) -> None:
        delta = line - self.line
        if delta != 0:
            self.out.append(DBG_ADVANCE_LINE)
            self.out += encode_sleb128(delta)
            self.line = line

    def write_line_number(self, address: int, line: int) -> None:
        line_delta = line - self.line
        address_delta = address - self.address
        if address_delta < 0:
            raise DexWriteError(
                "debug line entries must have non-decreasing code addresses "
                "(%d after %d)" % (address, self.address)
            )
        if line_delta < DBG_LINE_BASE or line_delta > DBG_LINE_BASE + DBG_LINE_RANGE - 1:
            self.write_advance_line(line)
            line_delta = 0
        # no else is intentional: both the PC and the line may need an advance
        if (line_delta < 2 and address_delta > 16) or (line_delta > 1 and address_delta > 15):
            self.write_advance_pc(address)
            address_delta = 0
        # a special opcode is emitted even for a zero diff: only it produces a
        # position entry
        self.write_special_opcode(line_delta, address_delta)

    def write_special_opcode(self, line_delta: int, address_delta: int) -> None:
        self.out.append(DBG_FIRST_SPECIAL + address_delta * DBG_LINE_RANGE + (line_delta - DBG_LINE_BASE))
        self.line += line_delta
        self.address += address_delta


def debug_info_size(info: DebugInfo, string_index: Callable[[str], int],
                    type_index: Callable[[str], int], code_units: Optional[int] = None) -> int:
    """Encoded size in bytes of ``info``."""
    return len(encode_debug_info(info, string_index, type_index, code_units))
