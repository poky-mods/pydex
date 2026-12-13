"""Dalvik opcode model.

The opcode and instruction-format tables in :mod:`pydex._opcode_data` are
auto-generated from the Google-maintained dexlib2 sources (``google/smali``),
so the semantics here are a direct port of ``Opcode.java`` / ``Format.java``.

Included:

* :class:`Opcode` - immutable description of an opcode (value, name, format,
  reference type, flags).
* :class:`Format` - instruction format with its size in bytes and the bit level
  operand layout used by the instruction encoder/decoder.
* payload pseudo-opcodes (``packed-switch-payload`` &co.), which live outside
  the 8-bit opcode space but appear as instructions in a code item.
"""
from __future__ import annotations

from typing import Dict, Iterable, List, NamedTuple, Optional, Tuple

from ._opcode_data import FORMATS, OPCODES, OPCODE_FLAGS

__all__ = [
    "Format",
    "Opcode",
    "by_value",
    "by_name",
    "FORMAT_BY_NAME",
    "ALL_OPCODES",
    "REFERENCE_NONE",
    "REFERENCE_STRING",
    "REFERENCE_TYPE",
    "REFERENCE_FIELD",
    "REFERENCE_METHOD",
    "REFERENCE_METHOD_PROTO",
    "REFERENCE_CALL_SITE",
    "REFERENCE_METHOD_HANDLE",
    "PAYLOAD_OPCODES",
]

# ---------------------------------------------------------------------------
# Reference types (which kind of pool an index operand points into)
# ---------------------------------------------------------------------------
REFERENCE_NONE = "NONE"
REFERENCE_STRING = "STRING"
REFERENCE_TYPE = "TYPE"
REFERENCE_FIELD = "FIELD"
REFERENCE_METHOD = "METHOD"
REFERENCE_METHOD_PROTO = "METHOD_PROTO"
REFERENCE_CALL_SITE = "CALL_SITE"
REFERENCE_METHOD_HANDLE = "METHOD_HANDLE"

#: Flags (mirrors Opcode.CAN_THROW etc.)
CAN_THROW = OPCODE_FLAGS["CAN_THROW"]
ODEX_ONLY = OPCODE_FLAGS["ODEX_ONLY"]
CAN_CONTINUE = OPCODE_FLAGS["CAN_CONTINUE"]
SETS_RESULT = OPCODE_FLAGS["SETS_RESULT"]
SETS_REGISTER = OPCODE_FLAGS["SETS_REGISTER"]
SETS_WIDE_REGISTER = OPCODE_FLAGS["SETS_WIDE_REGISTER"]
CAN_INITIALIZE_REFERENCE = OPCODE_FLAGS["CAN_INITIALIZE_REFERENCE"]

# ---------------------------------------------------------------------------
# Operand layout: name -> (bit offset inside the instruction, bit width, signed)
#
# An instruction is a sequence of little endian 16 bit code units; we treat it
# as one integer of ``size * 16`` bits so that a single extractor/inserter can
# handle every format, including the odd 4-bit register packing of 35c/45cc.
# ---------------------------------------------------------------------------
OperandSpec = Tuple[str, int, int, bool]

FORMAT_LAYOUT: Dict[str, Tuple[OperandSpec, ...]] = {
    "Format10x": (),
    "Format12x": (("A", 8, 4, False), ("B", 12, 4, False)),
    "Format11n": (("A", 8, 4, False), ("lit", 12, 4, True)),
    "Format11x": (("A", 8, 8, False),),
    "Format10t": (("target", 8, 8, True),),
    "Format20t": (("target", 16, 16, True),),
    "Format22x": (("A", 8, 8, False), ("B", 16, 16, False)),
    "Format21t": (("A", 8, 8, False), ("target", 16, 16, True)),
    "Format21s": (("A", 8, 8, False), ("lit", 16, 16, True)),
    "Format21h": (("A", 8, 8, False), ("lit", 16, 16, False)),  # literal << 16
    "Format21ih": (("A", 8, 8, False), ("lit", 16, 16, False)),
    "Format21lh": (("A", 8, 8, False), ("lit", 16, 16, False)),
    "Format21c": (("A", 8, 8, False), ("index", 16, 16, False)),
    "Format23x": (("A", 8, 8, False), ("B", 16, 8, False), ("C", 24, 8, False)),
    "Format22b": (("A", 8, 8, False), ("B", 16, 8, False), ("lit", 24, 8, True)),
    "Format22t": (("A", 8, 4, False), ("B", 12, 4, False), ("target", 16, 16, True)),
    "Format22s": (("A", 8, 4, False), ("B", 12, 4, False), ("lit", 16, 16, True)),
    "Format22c": (("A", 8, 4, False), ("B", 12, 4, False), ("index", 16, 16, False)),
    "Format22cs": (("A", 8, 4, False), ("B", 12, 4, False), ("index", 16, 16, False)),
    "Format32x": (("A", 16, 16, False), ("B", 32, 16, False)),
    "Format30t": (("target", 16, 32, True),),
    "Format31i": (("A", 8, 8, False), ("lit", 16, 32, True)),
    "Format31t": (("A", 8, 8, False), ("target", 16, 32, False)),  # payload offset
    "Format31c": (("A", 8, 8, False), ("index", 16, 32, False)),
    "Format35c": (("G", 8, 4, False), ("A", 12, 4, False), ("index", 16, 16, False),
                  ("C", 32, 4, False), ("D", 36, 4, False), ("E", 40, 4, False), ("F", 44, 4, False)),
    "Format3rc": (("A", 8, 8, False), ("index", 16, 16, False), ("C", 32, 16, False)),
    "Format45cc": (("G", 8, 4, False), ("A", 12, 4, False), ("index", 16, 16, False),
                   ("C", 32, 4, False), ("D", 36, 4, False), ("E", 40, 4, False), ("F", 44, 4, False),
                   ("index2", 48, 16, False)),
    "Format4rcc": (("A", 8, 8, False), ("index", 16, 16, False), ("C", 32, 16, False),
                   ("index2", 48, 16, False)),
    "Format51l": (("A", 8, 8, False), ("lit", 16, 64, True)),
    "Format20bc": (("A", 8, 8, False), ("index", 16, 16, False)),
    # pseudo-instruction formats: encoded by hand
    "PackedSwitchPayload": (),
    "SparseSwitchPayload": (),
    "ArrayPayload": (),
    "UnresolvedOdexInstruction": (),
}


class Format:
    """A Dalvik instruction format (``Format10x``, ``Format35c``, ...)."""

    __slots__ = ("name", "size", "is_payload", "layout")

    _cache: Dict[str, "Format"] = {}

    def __init__(self, name: str, size: int, is_payload: bool) -> None:
        self.name = name
        self.size = size
        self.is_payload = is_payload
        self.layout = FORMAT_LAYOUT.get(name, ())

    # -- factory ---------------------------------------------------------
    @classmethod
    def get(cls, name: str) -> "Format":
        fmt = cls._cache.get(name)
        if fmt is None:
            try:
                size, is_payload = FORMATS[name]
            except KeyError:
                raise KeyError("unknown instruction format %r" % name)
            fmt = cls(name, size, is_payload)
            cls._cache[name] = fmt
        return fmt

    # -- properties ------------------------------------------------------
    @property
    def code_units(self) -> int:
        """Size of the format in 16 bit code units."""
        return self.size // 2

    @property
    def operands(self) -> Tuple[str, ...]:
        return tuple(spec[0] for spec in self.layout)

    @property
    def register_operands(self) -> Tuple[str, ...]:
        return tuple(name for name, _o, _w, _s in self.layout if name in ("A", "B", "C", "D", "E", "F", "G"))

    @property
    def has_index(self) -> bool:
        return any(name in ("index", "index2") for name, _o, _w, _s in self.layout)

    @property
    def has_literal(self) -> bool:
        return any(name == "lit" for name, _o, _w, _s in self.layout)

    @property
    def has_target(self) -> bool:
        return any(name == "target" for name, _o, _w, _s in self.layout)

    def __repr__(self) -> str:
        return "<Format %s size=%d>" % (self.name, self.size)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Format) and other.name == self.name

    def __hash__(self) -> int:
        return hash(self.name)


class Opcode:
    """Immutable description of a single Dalvik opcode."""

    __slots__ = ("value", "enum_name", "name", "format", "reference_type", "reference_type2", "flags")

    _by_value: Dict[int, "Opcode"] = {}
    _by_name: Dict[str, "Opcode"] = {}

    def __init__(
        self,
        value: int,
        enum_name: str,
        name: str,
        format_name: str,
        reference_type: str,
        reference_type2: str,
        flags: int,
    ) -> None:
        self.value = value
        self.enum_name = enum_name
        self.name = name
        self.format = Format.get(format_name)
        self.reference_type = reference_type
        self.reference_type2 = reference_type2
        self.flags = flags

    # -- flags -----------------------------------------------------------
    @property
    def can_throw(self) -> bool:
        return bool(self.flags & CAN_THROW)

    @property
    def can_continue(self) -> bool:
        return bool(self.flags & CAN_CONTINUE)

    @property
    def sets_result(self) -> bool:
        return bool(self.flags & SETS_RESULT)

    @property
    def sets_register(self) -> bool:
        return bool(self.flags & SETS_REGISTER)

    @property
    def sets_wide_register(self) -> bool:
        return bool(self.flags & SETS_WIDE_REGISTER)

    @property
    def odex_only(self) -> bool:
        return bool(self.flags & ODEX_ONLY)

    @property
    def can_initialize_reference(self) -> bool:
        return bool(self.flags & CAN_INITIALIZE_REFERENCE)

    @property
    def is_payload(self) -> bool:
        return self.format.is_payload

    @property
    def is_jump(self) -> bool:
        """True for instructions whose operand is a branch target offset."""
        return self.format.has_target and self.name not in (
            "packed-switch",
            "sparse-switch",
            "fill-array-data",
        )

    @property
    def is_switch(self) -> bool:
        return self.name in ("packed-switch", "sparse-switch")

    @property
    def is_return(self) -> bool:
        return self.name.startswith("return")

    @property
    def is_invoke(self) -> bool:
        return self.name.startswith("invoke-")

    @property
    def is_wide(self) -> bool:
        return "wide" in self.name

    def __repr__(self) -> str:
        return "<Opcode 0x%02x %s %s>" % (self.value, self.name, self.format.name)

    def __str__(self) -> str:
        return self.name

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Opcode) and other.value == self.value

    def __hash__(self) -> int:
        return self.value


def _build_tables() -> None:
    for value, (enum_name, name, fmt, ref, ref2, flags) in OPCODES.items():
        opcode = Opcode(value, enum_name, name, fmt, ref, ref2, flags)
        Opcode._by_value[value] = opcode
        Opcode._by_name[name] = opcode


_build_tables()

#: Look up an opcode by its numeric value (payload pseudo-opcodes included).
BY_VALUE: Dict[int, Opcode] = Opcode._by_value
#: Look up an opcode by its mnemonic, e.g. ``"invoke-static"``.
BY_NAME: Dict[str, Opcode] = Opcode._by_name
FORMAT_BY_NAME = {name: Format.get(name) for name in FORMATS}
ALL_OPCODES: Tuple[Opcode, ...] = tuple(BY_VALUE[v] for v in sorted(BY_VALUE))


def by_value(value: int) -> Opcode:
    """Return the :class:`Opcode` for ``value``.

    :raises KeyError: if no such opcode exists
    """
    try:
        return Opcode._by_value[value]
    except KeyError:
        raise KeyError("unknown opcode 0x%02x" % value)


def by_name(name: str) -> Opcode:
    """Return the :class:`Opcode` with mnemonic ``name``."""
    try:
        return Opcode._by_name[name]
    except KeyError:
        raise KeyError("unknown opcode %r" % name)


NOP = by_name("nop")
GOTO = by_name("goto")
GOTO_16 = by_name("goto/16")
GOTO_32 = by_name("goto/32")
RETURN_VOID = by_name("return-void")
CONST_4 = by_name("const/4")
CONST_16 = by_name("const/16")
CONST = by_name("const")
MOVE = by_name("move")
MOVE_RESULT = by_name("move-result")
MOVE_EXCEPTION = by_name("move-exception")
MONITOR_ENTER = by_name("monitor-enter")
MONITOR_EXIT = by_name("monitor-exit")
PACKED_SWITCH = by_name("packed-switch")
SPARSE_SWITCH = by_name("sparse-switch")
FILL_ARRAY_DATA = by_name("fill-array-data")
PACKED_SWITCH_PAYLOAD = by_name("packed-switch-payload")
SPARSE_SWITCH_PAYLOAD = by_name("sparse-switch-payload")
ARRAY_PAYLOAD = by_name("array-payload")

PAYLOAD_OPCODES = (PACKED_SWITCH_PAYLOAD, SPARSE_SWITCH_PAYLOAD, ARRAY_PAYLOAD)
