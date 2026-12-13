"""Dalvik instruction decoding/encoding for every DEX instruction format.

The operand layout is table driven (see :data:`pydex.opcodes.FORMAT_LAYOUT`) so
all 36 formats - including the 4-bit register packing of ``35c``/``45cc`` and the
64 bit literal of ``51l`` - share one extractor/inserter.

Key semantics (verified against dexlib2):

* branch targets of ``10t``/``20t``/``21t``/``22t``/``30t`` are **signed code
  unit deltas** relative to the start of the instruction;
* the ``31t`` payload reference is also in **code units** (verified against
  dexlib2's ``newBuilderInstruction31t``), relative to the instruction start;
* switch payload entries are **code unit deltas relative to the address of the
  switch instruction** (not the payload);
* ``const/high16`` and ``const-wide/high16`` literals are stored shifted, here
  exposed as the logical value.

Instructions never store raw absolute offsets when they can avoid it: a decoded
method replaces targets with :class:`~pydex.code.Label` objects so bytecode can
be inserted/removed without recomputing offsets by hand.
"""
from __future__ import annotations

import struct
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple, Union

from .errors import InstructionError
from .opcodes import (
    FORMAT_BY_NAME,
    Format,
    Opcode,
    by_value,
)

__all__ = [
    "Instruction",
    "PackedSwitchPayload",
    "SparseSwitchPayload",
    "ArrayPayload",
    "LabelRef",
    "parse_instruction",
    "encode_instruction",
    "instruction_size",
    "format_for",
]

#: A branch target may be a label (preferred) or a pre-computed delta.
LabelRef = Any


class _LabelProto:
    """Duck-typed protocol for :class:`pydex.code.Label` (avoids a cycle)."""

    position: int


def _sx(value: int, bits: int) -> int:
    """Sign extend ``value`` of ``bits`` width."""
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def _mask(value: int, bits: int) -> int:
    if value < 0 or value >= (1 << bits):
        raise InstructionError("value %d does not fit in %d bits" % (value, bits))
    return value


class Instruction:
    """A single Dalvik instruction.

    Operands are stored in :attr:`operands` using the names from the format
    layout: registers ``A``..``G``, ``lit``, ``index``, ``index2`` and
    ``target``.  Branch targets use :attr:`target_label` when available.
    """

    __slots__ = ("opcode", "operands", "target_label", "raw", "address")

    def __init__(self, opcode: Opcode, operands: Optional[Dict[str, int]] = None) -> None:
        self.opcode = opcode
        self.operands: Dict[str, int] = dict(operands or {})
        self.target_label: Optional[Any] = None
        self.raw: Optional[bytes] = None
        self.address: int = 0  # code unit address, set by the parser

    # ------------------------------------------------------------------
    # construction helpers
    # ------------------------------------------------------------------
    @classmethod
    def of(cls, mnemonic: str, **operands: int) -> "Instruction":
        """Build an instruction by mnemonic, e.g. ``Instruction.of("const/4", A=0, lit=1)``."""
        from .opcodes import by_name

        opcode = by_name(mnemonic)
        return cls(opcode, operands)

    @classmethod
    def invoke(cls, mnemonic: str, registers: Sequence[int], index: int, index2: Optional[int] = None) -> "Instruction":
        """Build a ``35c``/``3rc``/``45cc``/``4rcc`` instruction from a register list.

        ``35c``/``45cc`` accept at most 5 registers and address them
        individually; ``3rc``/``4rcc`` address a contiguous range starting at the
        first register, so any count up to 255 fits (the range must still be
        contiguous, which is what the DEX format requires).
        """
        from .opcodes import by_name

        opcode = by_name(mnemonic)
        fmt = opcode.format.name
        regs = list(registers)
        if fmt in ("Format3rc", "Format4rcc"):
            if len(regs) > 0xFF:
                raise InstructionError("a /range invoke cannot pass more than 255 registers")
            for expected, reg in enumerate(regs):
                if not 0 <= reg <= 0xFFFF:
                    raise InstructionError("register v%d out of range" % reg)
                if expected and reg != regs[0] + expected:
                    raise InstructionError(
                        "%s needs a contiguous register range, got %r" % (mnemonic, regs)
                    )
        else:
            if len(regs) > 5:
                raise InstructionError(
                    "invoke with more than 5 registers must use a /range form (%s used)" % mnemonic
                )
            for reg in regs:
                if not 0 <= reg <= 0xFFFF:
                    raise InstructionError("register v%d out of range" % reg)
        operands: Dict[str, int] = {"index": index}
        if fmt in ("Format35c", "Format45cc"):
            operands["A"] = len(regs)
            names = ("C", "D", "E", "F")
            for name in names:
                operands[name] = 0
            for pos, reg in enumerate(regs):
                if pos < 4:
                    operands[names[pos]] = reg
                else:
                    operands["G"] = reg
        elif fmt in ("Format3rc", "Format4rcc"):
            operands["A"] = len(regs)
            operands["C"] = regs[0] if regs else 0
        else:
            raise InstructionError("%s is not an invoke-style opcode" % mnemonic)
        if fmt in ("Format45cc", "Format4rcc"):
            if index2 is None:
                raise InstructionError("%s requires a proto index" % mnemonic)
            operands["index2"] = index2
        return cls(opcode, operands)

    # ------------------------------------------------------------------
    # operand accessors
    # ------------------------------------------------------------------
    @property
    def format(self) -> Format:
        return self.opcode.format

    @property
    def name(self) -> str:
        return self.opcode.name

    @property
    def code_units(self) -> int:
        """Size of this instruction in 16 bit code units."""
        return self.instruction_code_units()

    @property
    def size(self) -> int:
        """Size of this instruction in bytes."""
        return self.instruction_code_units() * 2

    @property
    def registers(self) -> Tuple[int, ...]:
        """Register operands in DEX order (invoke register lists included)."""
        fmt = self.format.name
        ops = self.operands
        if fmt in ("Format35c", "Format45cc"):
            count = ops.get("A", 0)
            packed = (ops.get("C", 0), ops.get("D", 0), ops.get("E", 0), ops.get("F", 0), ops.get("G", 0))
            return tuple(packed[:count])
        if fmt in ("Format3rc", "Format4rcc"):
            count = ops.get("A", 0)
            first = ops.get("C", 0)
            return tuple(range(first, first + count))
        return tuple(ops[name] for name in ("A", "B", "C", "D", "E", "F", "G") if name in ops)

    @property
    def literal(self) -> Optional[int]:
        return self.operands.get("lit")

    @property
    def index(self) -> Optional[int]:
        return self.operands.get("index")

    @property
    def reference_index(self) -> Optional[int]:
        """The primary pool index operand (alias of :attr:`index`)."""
        return self.operands.get("index")

    @property
    def index2(self) -> Optional[int]:
        return self.operands.get("index2")

    @property
    def target(self) -> Optional[int]:
        """Raw branch delta (code units) or byte offset for ``31t``."""
        return self.operands.get("target")

    @property
    def is_payload(self) -> bool:
        return self.opcode.is_payload

    @property
    def is_jump(self) -> bool:
        return self.opcode.is_jump

    @property
    def is_switch(self) -> bool:
        return self.opcode.is_switch

    @property
    def is_return(self) -> bool:
        return self.opcode.is_return

    @property
    def is_invoke(self) -> bool:
        return self.opcode.is_invoke

    @property
    def next_address(self) -> int:
        """Code unit address of the following instruction."""
        return self.address + self.instruction_code_units()

    # ------------------------------------------------------------------
    # size / encoding
    # ------------------------------------------------------------------
    def instruction_code_units(self) -> int:
        """Size in code units (payload instructions override this)."""
        if self.format.is_payload:
            raise InstructionError("payload size must be computed by the payload class")
        if self.opcode.format.name == "UnresolvedOdexInstruction":
            raise InstructionError("cannot size an unresolved odex instruction")
        return self.opcode.format.code_units

    def encode(
        self,
        position: int = 0,
        resolve: Optional[Callable[[Any], int]] = None,
    ) -> bytes:
        """Encode to bytes.

        :param position: code unit address of this instruction inside the method
        :param resolve: callable mapping a label to its code unit address
        """
        if self.is_payload:
            raise InstructionError("payload instructions are encoded via encode_payload")
        fmt = self.format
        total_bits = fmt.size * 8
        value = self.opcode.value & 0xFF
        operand_values = self._effective_operands(position, resolve)
        for name, bit_offset, bit_width, signed in fmt.layout:
            raw = operand_values.get(name, 0)
            if bit_width == 64:
                raw &= (1 << 64) - 1
            elif signed:
                # two's complement truncation, then validate the range
                mask = (1 << bit_width) - 1
                truncated = raw & mask
                if raw >= 0 and raw > mask >> 1:
                    raise InstructionError(
                        "%s operand %s=%d does not fit in %d signed bits" % (self.name, name, raw, bit_width)
                    )
                if raw < 0 and raw < -(mask >> 1) - 1:
                    raise InstructionError(
                        "%s operand %s=%d does not fit in %d signed bits" % (self.name, name, raw, bit_width)
                    )
                raw = truncated
            else:
                raw = _mask(raw, bit_width)
            value |= raw << bit_offset
        if value >= (1 << total_bits):
            raise InstructionError("instruction 0x%x does not fit in %d bytes" % (value, fmt.size))
        return value.to_bytes(fmt.size, "little")

    def _effective_operands(self, position: int, resolve: Optional[Callable[[Any], int]]) -> Dict[str, int]:
        """Resolve label operands into raw deltas for the given position."""
        ops = self.operands
        fmt = self.format.name
        out = dict(ops)
        if self.target_label is not None:
            out["target"] = self._encode_target(self.target_label, position, resolve)
        elif "target" in ops:
            out["target"] = self._encode_raw_target(ops["target"])
        if fmt == "Format21ih":
            lit = ops.get("lit", 0)
            if lit & 0xFFFF:
                raise InstructionError("const/high16 literal 0x%x is not 16 bit aligned" % lit)
            out["lit"] = (lit >> 16) & 0xFFFF
        elif fmt == "Format21lh":
            lit = ops.get("lit", 0) & 0xFFFFFFFFFFFFFFFF
            if lit & 0xFFFFFFFFFFFF:
                raise InstructionError("const-wide/high16 literal 0x%x is not 48 bit aligned" % lit)
            out["lit"] = (lit >> 48) & 0xFFFF
        return out

    def _encode_target(self, label: Any, position: int, resolve: Optional[Callable[[Any], int]]) -> int:
        if resolve is None:
            try:
                target_pos = label.position
            except AttributeError:
                raise InstructionError("cannot resolve label %r without a resolver" % (label,))
        else:
            target_pos = resolve(label)
        fmt = self.format.name
        if fmt == "Format31t":
            delta = target_pos - position
            if delta < 0:
                raise InstructionError("payload reference cannot point backwards (%d code units)" % delta)
            return delta
        return target_pos - position

    def _encode_raw_target(self, target: int) -> int:
        fmt = self.format.name
        if fmt == "Format31t":
            return target
        return target

    def encode_payload(self, position: int = 0, switch_position: int = 0,
                       resolve: Optional[Callable[[Any], int]] = None) -> bytes:
        """Encode a payload pseudo-instruction (implemented by subclasses)."""
        raise InstructionError("not a payload instruction")

    # ------------------------------------------------------------------
    # misc
    # ------------------------------------------------------------------
    def set_target(self, label: Any) -> "Instruction":
        """Point this instruction at ``label`` (branch or payload)."""
        if not (self.format.has_target):
            raise InstructionError("%s has no target operand" % self.name)
        self.target_label = label
        return self

    def clear_target(self) -> "Instruction":
        self.target_label = None
        return self

    def clone(self) -> "Instruction":
        new = Instruction(self.opcode, self.operands)
        new.target_label = self.target_label
        new.raw = self.raw
        new.address = self.address
        return new

    def to_smali(self) -> str:
        """Format the instruction without its operands resolved (debug helper)."""
        parts = [self.name]
        if self.operands:
            parts.append(" ".join("%s=%s" % (k, v) for k, v in sorted(self.operands.items())))
        return " ".join(parts)

    def __repr__(self) -> str:
        return "<Instruction %s %r>" % (self.name, self.operands)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Instruction):
            return NotImplemented
        return self.opcode == other.opcode and self.operands == other.operands

    def __hash__(self) -> int:
        return hash((self.opcode.value, tuple(sorted(self.operands.items()))))


# ----------------------------------------------------------------------
# payloads
# ----------------------------------------------------------------------
class _Payload(Instruction):
    """Base class for the three payload pseudo-instruction formats."""

    __slots__ = ()

    def instruction_code_units(self) -> int:
        raise InstructionError("abstract payload")


class PackedSwitchPayload(_Payload):
    """``packed-switch-payload``: dense key range, one target per key."""

    __slots__ = ("first_key", "targets")

    def __init__(self, first_key: int = 0, targets: Optional[Sequence[LabelRef]] = None) -> None:
        from .opcodes import by_name

        super().__init__(by_name("packed-switch-payload"))
        self.first_key = first_key
        self.targets: List[LabelRef] = list(targets or ())

    @property
    def keys(self) -> List[int]:
        return [self.first_key + i for i in range(len(self.targets))]

    def instruction_code_units(self) -> int:
        return 4 + len(self.targets) * 2

    def encode_payload(self, position: int = 0, switch_position: int = 0,
                       resolve: Optional[Callable[[Any], int]] = None) -> bytes:
        out = bytearray()
        out += struct.pack("<HH", 0x0100, len(self.targets))
        out += struct.pack("<i", self.first_key)
        for target in self.targets:
            out += struct.pack("<i", _delta_to(target, switch_position, resolve))
        return bytes(out)

    def clone(self) -> "PackedSwitchPayload":
        return PackedSwitchPayload(self.first_key, list(self.targets))


class SparseSwitchPayload(_Payload):
    """``sparse-switch-payload``: sorted keys with one target each."""

    __slots__ = ("entries",)

    def __init__(self, entries: Optional[Sequence[Tuple[int, LabelRef]]] = None) -> None:
        from .opcodes import by_name

        super().__init__(by_name("sparse-switch-payload"))
        self.entries: List[Tuple[int, LabelRef]] = list(entries or ())

    @property
    def keys(self) -> List[int]:
        return [key for key, _target in self.entries]

    @property
    def targets(self) -> List[LabelRef]:
        return [target for _key, target in self.entries]

    def instruction_code_units(self) -> int:
        return 2 + len(self.entries) * 4

    def encode_payload(self, position: int = 0, switch_position: int = 0,
                       resolve: Optional[Callable[[Any], int]] = None) -> bytes:
        out = bytearray()
        out += struct.pack("<HH", 0x0200, len(self.entries))
        for key, _target in self.entries:
            out += struct.pack("<i", key)
        for _key, target in self.entries:
            out += struct.pack("<i", _delta_to(target, switch_position, resolve))
        return bytes(out)

    def clone(self) -> "SparseSwitchPayload":
        return SparseSwitchPayload(list(self.entries))


class ArrayPayload(_Payload):
    """``fill-array-data-payload`` / ``array-payload``."""

    __slots__ = ("element_width", "elements")

    def __init__(self, element_width: int = 1, elements: Optional[Sequence[int]] = None) -> None:
        from .opcodes import by_name

        super().__init__(by_name("array-payload"))
        self.element_width = element_width
        self.elements: List[int] = list(elements or ())

    def instruction_code_units(self) -> int:
        if self.element_width == 0:
            return 4
        total = 4 * 2 + self.element_width * len(self.elements)
        return (total + 1) // 2

    def encode_payload(self, position: int = 0, switch_position: int = 0,
                       resolve: Optional[Callable[[Any], int]] = None) -> bytes:
        width = self.element_width or 1
        if width not in (1, 2, 4, 8):
            raise InstructionError("invalid array-payload element width %d" % width)
        out = bytearray()
        out += struct.pack("<HH", 0x0300, width)
        out += struct.pack("<I", len(self.elements))
        fmt = {1: "<b", 2: "<h", 4: "<i", 8: "<q"}[width]
        for element in self.elements:
            out += struct.pack(fmt, element)
        if len(out) % 2:  # payloads are padded to a code unit, not to 4 bytes
            out += b"\x00"
        return bytes(out)

    def clone(self) -> "ArrayPayload":
        return ArrayPayload(self.element_width, list(self.elements))


def _delta_to(target: Any, switch_position: int, resolve: Optional[Callable[[Any], int]]) -> int:
    if isinstance(target, int):
        return target
    if resolve is not None:
        return resolve(target) - switch_position
    try:
        return target.position - switch_position
    except AttributeError:
        raise InstructionError("cannot resolve switch target %r" % (target,))


# ----------------------------------------------------------------------
# decoding
# ----------------------------------------------------------------------
def _units(data: bytes, offset: int, count: int, limit: int) -> int:
    size = count * 2
    if offset + size > limit:
        raise InstructionError(
            "truncated instruction at 0x%x: need %d code units, %d bytes left"
            % (offset, count, limit - offset)
        )
    return int.from_bytes(data[offset:offset + size], "little")


def _read_operand(value: int, bit_offset: int, bit_width: int, signed: bool) -> int:
    raw = (value >> bit_offset) & ((1 << bit_width) - 1)
    return _sx(raw, bit_width) if signed else raw


def _decode_payload(data: bytes, offset: int, ident: int, limit: int) -> Instruction:
    if ident == 0x0100:
        ident2, count = struct.unpack_from("<HH", data, offset)
        need = 8 + count * 4
        if offset + need > limit:
            raise InstructionError("truncated packed-switch-payload at 0x%x" % offset)
        first_key = struct.unpack_from("<i", data, offset + 4)[0]
        targets = list(struct.unpack_from("<%di" % count, data, offset + 8)) if count else []
        payload = PackedSwitchPayload(first_key, targets)
        payload.raw = data[offset:offset + need]
        payload.address = offset // 2
        return payload
    if ident == 0x0200:
        _ident, count = struct.unpack_from("<HH", data, offset)
        need = 4 + count * 8
        if offset + need > limit:
            raise InstructionError("truncated sparse-switch-payload at 0x%x" % offset)
        keys = list(struct.unpack_from("<%di" % count, data, offset + 4)) if count else []
        raw_targets = (
            list(struct.unpack_from("<%di" % count, data, offset + 4 + count * 4)) if count else []
        )
        payload = SparseSwitchPayload(list(zip(keys, raw_targets)))
        payload.raw = data[offset:offset + need]
        payload.address = offset // 2
        return payload
    if ident == 0x0300:
        _ident, width = struct.unpack_from("<HH", data, offset)
        count = struct.unpack_from("<I", data, offset + 4)[0]
        if width == 0:
            payload = ArrayPayload(1, [])
            payload.raw = data[offset:offset + 8]
            payload.address = offset // 2
            return payload
        if width not in (1, 2, 4, 8):
            raise InstructionError("invalid array-payload element width %d at 0x%x" % (width, offset))
        data_bytes = width * count
        need = 8 + data_bytes
        padded = need + (need % 2)
        if offset + padded > limit:
            raise InstructionError("truncated array-payload at 0x%x" % offset)
        fmt = {1: "<%db" % count, 2: "<%dh" % count, 4: "<%di" % count, 8: "<%dq" % count}[width]
        elements = list(struct.unpack_from(fmt, data, offset + 8)) if count else []
        payload = ArrayPayload(width, elements)
        payload.raw = data[offset:offset + padded]
        payload.address = offset // 2
        return payload
    raise InstructionError("unknown payload identifier 0x%04x at 0x%x" % (ident, offset))


def parse_instruction(data: bytes, offset: int, limit: Optional[int] = None) -> Instruction:
    """Decode the instruction at ``offset``.

    :param data: buffer containing the code item instructions
    :param offset: byte offset of the instruction
    :param limit: exclusive end offset (defaults to ``len(data)``)
    :return: an :class:`Instruction` (or payload subclass), with ``address`` set
        to ``offset // 2`` and ``raw`` holding the original bytes
    """
    if limit is None:
        limit = len(data)
    if offset + 2 > limit:
        raise InstructionError("instruction offset 0x%x outside code item" % offset)
    unit0 = struct.unpack_from("<H", data, offset)[0]
    opcode_value = unit0 & 0xFF
    if opcode_value == 0 and (unit0 >> 8) in (0x01, 0x02, 0x03):
        ident = unit0
        return _decode_payload(data, offset, ident, limit)

    try:
        opcode = by_value(opcode_value)
    except KeyError:
        raise InstructionError("invalid opcode 0x%02x at 0x%x" % (opcode_value, offset))

    fmt = opcode.format
    if fmt.name in ("PackedSwitchPayload", "SparseSwitchPayload", "ArrayPayload"):
        # payloads are only valid with the 0x01xx/0x02xx/0x03xx identifiers above
        raise InstructionError("misplaced payload opcode at 0x%x" % offset)
    units = _units(data, offset, fmt.code_units, limit)
    operands: Dict[str, int] = {}
    for name, bit_offset, bit_width, signed in fmt.layout:
        operands[name] = _read_operand(units, bit_offset, bit_width, signed)

    if fmt.name == "Format21ih":
        operands["lit"] = _sx(operands["lit"], 16) << 16
    elif fmt.name == "Format21lh":
        operands["lit"] = _sx(operands["lit"], 16) << 48

    instruction = Instruction(opcode, operands)
    instruction.raw = data[offset:offset + fmt.size]
    instruction.address = offset // 2
    return instruction


def encode_instruction(instruction: Instruction, position: int = 0,
                       resolve: Optional[Callable[[Any], int]] = None) -> bytes:
    """Encode any instruction, including payloads."""
    if instruction.is_payload:
        switch_position = instruction.operands.get("switch_position", position)
        return instruction.encode_payload(position, switch_position, resolve)
    return instruction.encode(position, resolve)


def instruction_size(instruction: Instruction) -> int:
    """Size in code units of any instruction (payloads included)."""
    return instruction.instruction_code_units()


def format_for(opcode_name: str) -> Format:
    """Return the :class:`Format` used by the named opcode."""
    from .opcodes import by_name

    return by_name(opcode_name).format
