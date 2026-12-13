"""Code items, labels, try/catch blocks and mutable method implementations.

This is the bytecode engineering core of PyDex, roughly equivalent to
``dexlib2``'s ``MutableMethodImplementation`` + ``DexBackedCodeItem``:

* decoded methods keep their branch targets as :class:`Label` objects, so
  instructions can be inserted, replaced or deleted freely;
* :meth:`MethodImplementation.assemble` performs a layout pass (assigning code
  unit addresses), widens ``goto``/``goto/16`` instructions when needed and
  emits a spec compliant ``code_item``;
* try/catch handlers, handler de-duplication and the ``tries_size`` padding
  rules follow the DEX specification exactly.
"""
from __future__ import annotations

import struct
import bisect
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from .debug import DebugInfo, parse_debug_info
from .errors import DexParseError, InstructionError
from .instruction import (
    ArrayPayload,
    Instruction,
    PackedSwitchPayload,
    SparseSwitchPayload,
    parse_instruction,
)
from .leb128 import encode_uleb128, read_uleb128, read_sleb128
from .opcodes import by_name

__all__ = [
    "Label",
    "ExceptionHandler",
    "TryBlock",
    "CodeItem",
    "MethodImplementation",
    "CatchHandler",
    "compute_outs_size",
]

#: Branch formats and their signed range in code units
#: Per format branch reach ``(low, high, next_wider_opcode)``.  ``goto`` can grow
#: to ``goto/16`` and then ``goto/32``; conditional branches have a fixed size and
#: must be rewritten by inserting an intermediate ``goto``.
_BRANCH_RANGES = {
    "Format10t": (-128, 127, "goto/16"),
    "Format20t": (-32768, 32767, "goto/32"),
    "Format30t": (-(1 << 31), (1 << 31) - 1, None),
    "Format21t": (-32768, 32767, None),
    "Format22t": (-32768, 32767, None),
}

_PAYLOAD_FORMATS = ("PackedSwitchPayload", "SparseSwitchPayload", "ArrayPayload")


class Label:
    """A position inside a method body, resolved during layout."""

    __slots__ = ("position", "index", "_name")

    def __init__(self, position: int = 0, index: Optional[int] = None, name: Optional[str] = None) -> None:
        self.position = position
        self.index = index
        self._name = name

    def __repr__(self) -> str:
        name = (" %s" % self._name) if self._name else ""
        return "<Label%s @0x%x>" % (name, self.position)

    @property
    def address(self) -> int:
        return self.position


class ExceptionHandler:
    """One ``catch`` clause of a try block."""

    __slots__ = ("exception_type", "handler_label")

    def __init__(self, exception_type: Optional[str], handler_label: Label) -> None:
        self.exception_type = exception_type
        self.handler_label = handler_label

    def __repr__(self) -> str:
        return "<ExceptionHandler %s -> %r>" % (self.exception_type or "<any>", self.handler_label)

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, ExceptionHandler)
            and other.exception_type == self.exception_type
            and other.handler_label is self.handler_label
        )


class TryBlock:
    """A protected range ``[start, end)`` with its handlers."""

    __slots__ = ("start_label", "end_label", "handlers")

    def __init__(self, start_label: Label, end_label: Label, handlers: Sequence[ExceptionHandler]) -> None:
        self.start_label = start_label
        self.end_label = end_label
        self.handlers: List[ExceptionHandler] = list(handlers)

    @property
    def start_address(self) -> int:
        return self.start_label.position

    @property
    def end_address(self) -> int:
        return self.end_label.position

    @property
    def length(self) -> int:
        return self.end_label.position - self.start_label.position

    def __repr__(self) -> str:
        return "<TryBlock 0x%x-0x%x handlers=%d>" % (
            self.start_address,
            self.end_address,
            len(self.handlers),
        )


class CatchHandler:
    """Raw ``encoded_catch_handler`` (index based, used by :class:`CodeItem`)."""

    __slots__ = ("handlers",)

    def __init__(self, handlers: Sequence[Tuple[Optional[int], int]]) -> None:
        #: ``[(type_idx or None, handler_address), ...]``; ``None`` = catch-all
        self.handlers: List[Tuple[Optional[int], int]] = list(handlers)

    @property
    def size(self) -> int:
        return len(self.handlers)

    def to_bytes(self) -> bytes:
        typed = [(t, a) for t, a in self.handlers if t is not None]
        catch_all = [a for t, a in self.handlers if t is None]
        out = bytearray()
        if catch_all:
            from .leb128 import encode_sleb128

            out += encode_sleb128(-len(typed))
        else:
            from .leb128 import encode_sleb128

            out += encode_sleb128(len(typed))
        for type_idx, address in typed:
            out += encode_uleb128(type_idx)
            out += encode_uleb128(address)
        if catch_all:
            out += encode_uleb128(catch_all[0])
        return bytes(out)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, CatchHandler) and other.handlers == self.handlers

    def __hash__(self) -> int:
        return hash(tuple(self.handlers))


class CodeItem:
    """A parsed, immutable ``code_item``.

    Used by :class:`~pydex.dexfile.DexFile` for cheap random access and by the
    layout-preserving writer to copy unmodified bytecode verbatim.
    """

    __slots__ = (
        "registers_size",
        "ins_size",
        "outs_size",
        "insns",
        "tries",
        "handlers",
        "debug_info_off",
        "offset",
        "raw",
    )

    def __init__(
        self,
        registers_size: int = 0,
        ins_size: int = 0,
        outs_size: int = 0,
        insns: bytes = b"",
        tries: Optional[Sequence[Tuple[int, int, int]]] = None,
        handlers: Optional[Sequence[CatchHandler]] = None,
        debug_info_off: int = 0,
        offset: int = -1,
        raw: Optional[bytes] = None,
    ) -> None:
        self.registers_size = registers_size
        self.ins_size = ins_size
        self.outs_size = outs_size
        self.insns = insns
        self.tries: List[Tuple[int, int, int]] = list(tries or ())
        self.handlers: List[CatchHandler] = list(handlers or ())
        self.debug_info_off = debug_info_off
        self.offset = offset
        self.raw = raw

    # ------------------------------------------------------------------
    @property
    def insns_size(self) -> int:
        """Size of the instruction stream in code units."""
        return len(self.insns) // 2

    @property
    def tries_size(self) -> int:
        return len(self.tries)

    # ------------------------------------------------------------------
    @classmethod
    def from_bytes(cls, data: bytes, offset: int, limit: Optional[int] = None) -> "CodeItem":
        """Parse a ``code_item`` (without resolving the debug info)."""
        if not isinstance(data, (bytes, bytearray, memoryview)):
            data = data.data
        if limit is None:
            limit = len(data)
        start = offset
        if offset + 16 > limit:
            raise DexParseError("truncated code_item at 0x%x" % offset)
        registers_size, ins_size, outs_size, tries_size = struct.unpack_from("<HHHH", data, offset)
        debug_info_off, insns_size = struct.unpack_from("<II", data, offset + 8)
        offset += 16
        if offset + insns_size * 2 > limit:
            raise DexParseError("code_item at 0x%x: insns_size 0x%x exceeds file" % (start, insns_size))
        insns = data[offset:offset + insns_size * 2]
        offset += insns_size * 2
        tries: List[Tuple[int, int, int]] = []
        handlers: List[CatchHandler] = []
        if tries_size:
            if insns_size & 1:
                offset += 2  # padding to 4 byte alignment
            if offset + tries_size * 8 > limit:
                raise DexParseError("code_item at 0x%x: truncated try_item array" % start)
            for i in range(tries_size):
                start_addr, insn_count, handler_off = struct.unpack_from("<IHH", data, offset)
                tries.append((start_addr, insn_count, handler_off))
                offset += 8
            if offset >= limit:
                raise DexParseError("code_item at 0x%x: missing catch handler list" % start)
            list_start = offset
            handlers_size, offset = read_uleb128(data, offset, limit)
            for _ in range(handlers_size):
                handler, offset = _read_catch_handler(data, offset, limit)
                handlers.append(handler)
            assert list_start  # keep for clarity
        return cls(
            registers_size,
            ins_size,
            outs_size,
            insns,
            tries,
            handlers,
            debug_info_off,
            start,
            raw=data[start:offset],
        )

    # ------------------------------------------------------------------
    def to_bytes(self) -> bytes:
        """Serialise back to a ``code_item`` (debug_info_off preserved)."""
        return encode_code_item(
            self.registers_size,
            self.ins_size,
            self.outs_size,
            self.insns,
            self.tries,
            self.handlers,
            self.debug_info_off,
        )


def _read_catch_handler(data: bytes, offset: int, limit: int) -> Tuple[CatchHandler, int]:
    size, offset = read_sleb128(data, offset, limit)
    typed_count = abs(size)
    handlers: List[Tuple[Optional[int], int]] = []
    for _ in range(typed_count):
        type_idx, offset = read_uleb128(data, offset, limit)
        address, offset = read_uleb128(data, offset, limit)
        handlers.append((type_idx, address))
    if size <= 0:
        catch_all, offset = read_uleb128(data, offset, limit)
        handlers.append((None, catch_all))
    return CatchHandler(handlers), offset


def encode_code_item(
    registers_size: int,
    ins_size: int,
    outs_size: int,
    insns: bytes,
    tries: Sequence[Tuple[int, int, int]],
    handlers: Sequence[CatchHandler],
    debug_info_off: int,
) -> bytes:
    """Serialise a ``code_item``.

    ``tries`` entries are ``(start_addr, insn_count, handler_off)`` as stored in
    the file; use :meth:`MethodImplementation.assemble` to build them from
    labels.
    """
    insns_size = len(insns) // 2
    if len(insns) % 2:
        raise DexParseError("instruction stream must be code unit aligned")
    out = bytearray()
    out += struct.pack("<HHHH", registers_size, ins_size, outs_size, len(tries))
    out += struct.pack("<II", debug_info_off, insns_size)
    out += insns
    if tries:
        if insns_size & 1:
            out += b"\x00\x00"
        for start_addr, insn_count, handler_off in tries:
            out += struct.pack("<IHH", start_addr, insn_count, handler_off)
        out += encode_uleb128(len(handlers))
        for handler in handlers:
            out += handler.to_bytes()
    return bytes(out)


def compute_outs_size(instructions: Iterable[Instruction]) -> int:
    """Maximum number of outgoing argument words across invoke instructions."""
    outs = 0
    for instruction in instructions:
        if instruction.opcode.name.startswith("invoke-"):
            count = instruction.operands.get("A", 0)
            if instruction.opcode.format.name in ("Format3rc", "Format4rcc"):
                count = instruction.operands.get("A", 0)
            outs = max(outs, count)
    return outs


class MethodImplementation:
    """A mutable method body: instructions, try/catch blocks and debug info."""

    __slots__ = (
        "register_count",
        "ins_count",
        "outs_count",
        "_instructions",
        "_labels",
        "try_blocks",
        "debug_info",
        "code_units",
        "_address_to_index",
        "_index_to_address",
        "_switch_base",
        "_switch_by_payload",
        "_owns_labels",
    )

    def __init__(
        self,
        register_count: int = 0,
        instructions: Optional[Sequence[Instruction]] = None,
        try_blocks: Optional[Sequence[TryBlock]] = None,
        debug_info: Optional[DebugInfo] = None,
    ) -> None:
        self.register_count = register_count
        self.ins_count = 0
        self.outs_count = 0
        self._instructions: List[Instruction] = list(instructions or ())
        self._labels: Dict[int, List[Label]] = {}
        self.try_blocks: List[TryBlock] = list(try_blocks or ())
        self.debug_info = debug_info
        self.code_units = 0
        self._address_to_index: Dict[int, int] = {}
        self._index_to_address: List[int] = []
        self._switch_base: Dict[int, int] = {}
        self._switch_by_payload: Dict[int, Instruction] = {}
        self._owns_labels = True

    # ------------------------------------------------------------------
    # accessors
    # ------------------------------------------------------------------
    @property
    def instructions(self) -> List[Instruction]:
        return self._instructions

    def __len__(self) -> int:
        return len(self._instructions)

    def __iter__(self) -> Iterator[Instruction]:
        return iter(self._instructions)

    def __getitem__(self, index: int) -> Instruction:
        return self._instructions[index]

    # ------------------------------------------------------------------
    # labels
    # ------------------------------------------------------------------
    def new_label(self, index: Optional[int] = None, name: Optional[str] = None) -> Label:
        """Create a label attached to instruction ``index``."""
        label = Label(0, index, name)
        if index is not None:
            self._labels.setdefault(index, []).append(label)
        return label

    def labels_at(self, index: int) -> List[Label]:
        return self._labels.get(index, [])

    def label_at(self, index: int) -> Label:
        """Return the primary label at ``index``, creating one if needed."""
        labels = self._labels.get(index)
        if labels:
            return labels[0]
        return self.new_label(index)

    def set_label(self, index: int, label: Label) -> Label:
        """Attach an existing label to ``index``."""
        label.index = index
        self._labels.setdefault(index, []).append(label)
        return label

    def remove_label(self, label: Label) -> None:
        for index, labels in list(self._labels.items()):
            if label in labels:
                labels.remove(label)
                if not labels:
                    del self._labels[index]

    def index_of_address(self, address: int) -> int:
        """Instruction index for a code unit ``address`` (len if at the end)."""
        if not self._address_to_index:
            self.layout()
        index = self._address_to_index.get(address)
        if index is not None:
            return index
        if address >= self.code_units:
            return len(self._instructions)
        addresses = self._index_to_address
        if not addresses:
            return 0
        position = bisect.bisect_right(addresses, address) - 1
        if position < 0:
            return 0
        return position

    def address_of_index(self, index: int) -> int:
        if not self._address_to_index:
            self.layout()
        if index >= len(self._instructions):
            return self.code_units
        return self._instructions[index].address

    # ------------------------------------------------------------------
    # editing
    # ------------------------------------------------------------------
    def _shift_labels(self, from_index: int, delta: int) -> None:
        if delta == 0:
            return
        updated: Dict[int, List[Label]] = {}
        for index, labels in self._labels.items():
            if index >= from_index:
                new_index = index + delta
                for label in labels:
                    label.index = new_index
                updated[new_index] = labels
            else:
                updated[index] = labels
        self._labels = updated

    def _reindex_debug_items(self, start: int, removed: int, inserted: int) -> None:
        """Keep debug items attached after replacing instructions at ``start``.

        ``removed`` instructions are replaced by ``inserted`` instructions; items
        that pointed inside the removed range collapse to its start, later ones
        shift by the size difference.
        """
        if not self.debug_info:
            return
        delta = inserted - removed
        for item in self.debug_info.items:
            index = item.location_index
            if index is None or index < start:
                continue
            if index < start + removed:
                item.location_index = start
            else:
                item.location_index = index + delta

    def insert(self, index: int, *instructions: Instruction) -> None:
        """Insert instructions before ``index``."""
        if not 0 <= index <= len(self._instructions):
            raise IndexError("insert index %d out of range" % index)
        self._shift_labels(index, len(instructions))
        self._reindex_debug_items(index, 0, len(instructions))
        self._instructions[index:index] = list(instructions)

    def remove(self, index: int, count: int = 1) -> List[Instruction]:
        """Remove ``count`` instructions starting at ``index``."""
        removed = self._instructions[index:index + count]
        del self._instructions[index:index + count]
        for i in range(index, index + count):
            self._labels.pop(i, None)
        self._shift_labels(index + count, -count)
        self._reindex_debug_items(index, count, 0)
        return removed

    def replace(self, index: int, *instructions: Instruction) -> Instruction:
        """Replace the instruction at ``index`` (must keep the same size)."""
        if index >= len(self._instructions):
            raise IndexError("replace index %d out of range" % index)
        old = self._instructions[index]
        if instructions:
            new_size = sum(i.instruction_code_units() for i in instructions)
            if new_size != old.instruction_code_units():
                raise InstructionError(
                    "replacement for index %d changes size (%d -> %d code units); "
                    "use insert/remove for size changing edits"
                    % (index, old.instruction_code_units(), new_size)
                )
        for new in instructions:
            if old.target_label is not None and new.target_label is None and new.format.has_target:
                new.target_label = old.target_label
        self._instructions[index:index + 1] = list(instructions)
        return old

    def replace_all(self, instructions: Sequence[Instruction]) -> None:
        """Replace the whole instruction stream (labels are kept where possible)."""
        self._instructions = list(instructions)

    def nop_out(self, index: int, count: int = 1) -> None:
        """Replace instructions by ``nop`` while keeping the exact code size.

        Multi code unit instructions become a sequence of ``nop``s so all
        offsets, branch targets and try ranges stay valid.  Labels attached to a
        replaced instruction are moved to the first ``nop`` of the sequence, and
        labels after the range are re-indexed, so branches and try blocks keep
        pointing at the same code address.
        """
        if index < 0 or index >= len(self._instructions):
            raise IndexError("nop_out index %d out of range (%d instructions)"
                             % (index, len(self._instructions)))
        count = max(1, min(count, len(self._instructions) - index))
        nop = by_name("nop")

        extra = 0
        for position in range(index, index + count):
            instruction = self._instructions[position]
            if instruction.is_payload:
                raise InstructionError("cannot nop out a payload at index %d" % position)
            extra += instruction.instruction_code_units() - 1

        # labels inside the replaced range move to the first nop
        moved: List[Label] = []
        for position in range(index + 1, index + count):
            moved.extend(self._labels.pop(position, ()))
        if moved:
            self._labels.setdefault(index, []).extend(moved)
        # labels after the range shift by the number of extra nops inserted
        self._shift_labels(index + count, extra)
        self._reindex_debug_items(index, count, count + extra)

        new_instructions: List[Instruction] = []
        for position, instruction in enumerate(self._instructions):
            if index <= position < index + count:
                units = instruction.instruction_code_units()
                new_instructions.extend(Instruction(nop, {}) for _ in range(units))
            else:
                new_instructions.append(instruction)
        self._instructions = new_instructions
        self._address_to_index = {}

    # ------------------------------------------------------------------
    # layout / assembly
    # ------------------------------------------------------------------
    def layout(self) -> int:
        """Assign code unit addresses to instructions and labels."""
        address = 0
        index_to_address: List[int] = []
        address_to_index: Dict[int, int] = {}
        for index, instruction in enumerate(self._instructions):
            index_to_address.append(address)
            address_to_index[address] = index
            instruction.address = address
            for label in self._labels.get(index, ()):
                label.position = address
            address += instruction.instruction_code_units()
        for label in self._labels.get(len(self._instructions), ()):
            label.position = address
        self.code_units = address
        self._address_to_index = address_to_index
        self._index_to_address = index_to_address
        # map payload addresses to the address of the switch instruction using them
        self._switch_base = {}
        self._switch_by_payload = {}
        for instruction in self._instructions:
            if instruction.format.name == "Format31t" and instruction.target_label is not None:
                payload_address = instruction.target_label.position
                self._switch_base[payload_address] = instruction.address
                self._switch_by_payload[payload_address] = instruction
        return address

    def _payload_position(self, payload: Any) -> int:
        label = payload if isinstance(payload, Label) else None
        if label is not None:
            return label.position
        position = getattr(payload, "position", None)
        if position is None:
            raise InstructionError("payload %r has no position" % (payload,))
        return position

    def widen_branches(self) -> bool:
        """Widen ``goto`` instructions whose target no longer fits.

        :return: True if anything changed (callers should re-run layout)
        """
        self.layout()
        return self._widen_pass()

    def _widen_pass(self) -> bool:
        """Widen out-of-range branches; assumes :meth:`layout` was just run."""
        changed = False
        for instruction in self._instructions:
            fmt = instruction.format.name
            if fmt not in _BRANCH_RANGES:
                continue
            if instruction.target_label is None:
                continue
            low, high, wider = _BRANCH_RANGES[fmt]
            delta = instruction.target_label.position - instruction.address
            if low <= delta <= high:
                continue
            if wider is None:
                raise InstructionError(
                    "%s at 0x%x cannot reach 0x%x (%+d code units): rewrite the "
                    "method or insert an intermediate goto"
                    % (instruction.name, instruction.address, instruction.target_label.position, delta)
                )
            instruction.opcode = by_name(wider)
            changed = True
        return changed

    def _align_payloads(self) -> bool:
        """Insert a ``nop`` before any payload that would start at an odd address.

        The DEX format requires ``packed-switch-payload``, ``sparse-switch-payload``
        and ``array-payload`` to be 4 byte (one code unit) aligned.  Compilers
        normally get this right, but a body edited by hand may not, so assembly
        normalises it by growing the preceding instruction stream by one ``nop``.

        :return: True if any instruction was inserted
        """
        changed = False
        address = 0
        index = 0
        nop = None
        while index < len(self._instructions):
            instruction = self._instructions[index]
            if instruction.is_payload and address & 1:
                if nop is None:
                    nop = by_name("nop")
                # insert() re-indexes every label at or after ``index``, which
                # includes the label the referring switch points at.
                self.insert(index, Instruction(nop, {}))
                changed = True
                address += 1
                index += 1
            address += instruction.instruction_code_units()
            index += 1
        return changed

    def assemble(self, max_passes: int = 8) -> bytes:
        """Encode the instruction stream (code units only, no code_item header).

        Assembly normalises the body as needed: payloads are aligned by inserting
        ``nop`` padding and ``goto`` instructions are widened to ``goto/16`` or
        ``goto/32`` when their target is out of reach.
        """
        self.layout()
        for _ in range(max_passes):
            changed = self._align_payloads()
            if changed:
                self.layout()
            changed = self._widen_pass() or changed
            if not changed:
                break
            self.layout()
        else:
            raise InstructionError(
                "method layout did not converge after %d passes" % max_passes
            )
        resolve = lambda label: label.position
        out = bytearray()
        for index, instruction in enumerate(self._instructions):
            if instruction.is_payload:
                data = instruction.encode_payload(
                    instruction.address, self._switch_base.get(instruction.address, 0), resolve
                )
            else:
                data = instruction.encode(instruction.address, resolve)
            if len(data) != instruction.instruction_code_units() * 2:
                raise InstructionError(
                    "encoded size mismatch for %s at index %d: %d != %d bytes"
                    % (instruction.name, index, len(data), instruction.instruction_code_units() * 2)
                )
            out += data
        return bytes(out)

    def assemble_code_item(self, debug_info_off: int = 0,
                           type_index: Optional[Callable[[str], int]] = None) -> bytes:
        """Encode a complete ``code_item``.

        :param debug_info_off: file offset of the debug info (0 if none)
        :param type_index: resolver mapping exception type descriptors to pool
            indexes (required when the method has try/catch blocks)
        """
        insns = self.assemble()
        tries, handlers = self._encode_tries(type_index)
        return encode_code_item(
            self.register_count,
            self.ins_count,
            max(self.outs_count, compute_outs_size(self._instructions)),
            insns,
            tries,
            handlers,
            debug_info_off,
        )

    def _encode_tries(self, type_index: Optional[Callable[[str], int]] = None
                      ) -> Tuple[List[Tuple[int, int, int]], List[CatchHandler]]:
        if not self.try_blocks:
            return [], []
        entries: List[Tuple[int, int, List[Tuple[Optional[int], int]]]] = []
        for block in self.try_blocks:
            start = block.start_label.position
            end = block.end_label.position
            if end < start:
                raise InstructionError("try block %r ends before it starts" % (block,))
            if end == start:
                continue
            resolved = []
            for handler in block.handlers:
                resolved.append((_resolve_type_index(handler.exception_type, type_index),
                                 handler.handler_label.position))
            entries.append((start, end - start, resolved))
        entries.sort(key=lambda item: item[0])
        # validate non overlapping
        for i in range(1, len(entries)):
            if entries[i - 1][0] + entries[i - 1][1] > entries[i][0]:
                raise InstructionError("overlapping try blocks in method body")
        unique: Dict[Tuple[Tuple[Optional[int], int], ...], int] = {}
        handlers: List[CatchHandler] = []
        for _start, _count, resolved in entries:
            key = tuple(resolved)
            if key not in unique:
                unique[key] = len(handlers)
                handlers.append(CatchHandler(resolved))
        # handler_off is relative to the start of the encoded_catch_handler_list,
        # i.e. it includes the uleb128 element count (verified against dexlib2).
        handler_offsets = _handler_offsets(handlers)
        tries = [
            (start, count, handler_offsets[unique[tuple(resolved)]])
            for start, count, resolved in entries
        ]
        return tries, handlers

    # ------------------------------------------------------------------
    # decoding
    # ------------------------------------------------------------------
    @classmethod
    def from_code_item(
        cls,
        code_item: CodeItem,
        resolve_string: Optional[Callable[[int], str]] = None,
        resolve_type: Optional[Callable[[int], str]] = None,
        debug_info: Optional[DebugInfo] = None,
    ) -> "MethodImplementation":
        """Decode a :class:`CodeItem` into a mutable implementation.

        The type indexes of catch handlers are resolved through
        ``resolve_type`` so the model is pool independent; when it is omitted the
        raw indexes are kept as ``"@<idx>"`` strings (useful for pure bytecode
        work without a full dex file).
        """
        if resolve_string is None:
            resolve_string = lambda idx: "@%d" % idx  # noqa: E731
        if resolve_type is None:
            resolve_type = lambda idx: "@%d" % idx  # noqa: E731

        impl = cls(code_item.registers_size)
        impl.ins_count = code_item.ins_size
        impl.outs_count = code_item.outs_size
        impl.debug_info = debug_info

        data = code_item.insns
        limit = len(data)
        instructions: List[Instruction] = []
        offset = 0
        address = 0
        while offset < limit:
            instruction = parse_instruction(data, offset, limit)
            instruction.address = address
            instructions.append(instruction)
            units = instruction.instruction_code_units()
            offset += units * 2
            address += units
        impl._instructions = instructions
        code_size = address

        # address -> label, created lazily for branch targets
        labels: Dict[int, Label] = {}
        index_by_address: Dict[int, int] = {}
        boundaries: List[int] = []
        address = 0
        for index, instruction in enumerate(instructions):
            index_by_address[address] = index
            boundaries.append(address)
            address += instruction.instruction_code_units()

        def label_for(target_address: int) -> Label:
            label = labels.get(target_address)
            if label is None:
                index = index_by_address.get(target_address)
                if index is None:
                    if target_address == code_size:
                        # a try block may end exactly at the end of the code
                        index = len(instructions)
                    else:
                        # corrupt / obfuscated target: attach to the preceding
                        # instruction so parsing never fails; DexFile.verify()
                        # reports these as errors
                        index = max(0, bisect.bisect_right(boundaries, target_address) - 1)
                label = Label(target_address, index)
                labels[target_address] = label
                impl.set_label(label.index, label)
            return label

        # first pass: payload referrers (switch instructions)
        payload_base: Dict[int, int] = {}
        for instruction in instructions:
            if instruction.format.name == "Format31t":
                target_units = instruction.operands.get("target", 0)
                payload_base[instruction.address + target_units] = instruction.address

        # second pass: resolve branch / payload / switch targets
        for instruction in instructions:
            fmt = instruction.format.name
            if fmt == "Format31t":
                target_units = instruction.operands.get("target", 0)
                instruction.target_label = label_for(instruction.address + target_units)
            elif fmt in _BRANCH_RANGES:
                delta = instruction.operands.get("target", 0)
                target_units = instruction.address + delta
                if 0 <= target_units <= address:
                    instruction.target_label = label_for(target_units)
            elif fmt == "PackedSwitchPayload":
                base = payload_base.get(instruction.address, 0)
                targets: List[Any] = []
                for raw in instruction.targets:
                    if isinstance(raw, int):
                        address_target = base + raw
                        if 0 <= address_target <= address:
                            targets.append(label_for(address_target))
                        else:
                            targets.append(raw)
                    else:
                        targets.append(raw)
                instruction.targets = targets
            elif fmt == "SparseSwitchPayload":
                base = payload_base.get(instruction.address, 0)
                entries = []
                for key, raw in instruction.entries:
                    if isinstance(raw, int):
                        address_target = base + raw
                        if 0 <= address_target <= address:
                            entries.append((key, label_for(address_target)))
                        else:
                            entries.append((key, raw))
                    else:
                        entries.append((key, raw))
                instruction.entries = entries

        # try/catch
        if code_item.tries:
            handler_offsets = _handler_offset_map(code_item)
            for start_addr, insn_count, handler_off in code_item.tries:
                handler = handler_offsets.get(handler_off)
                if handler is None:
                    raise DexParseError(
                        "try_item at 0x%x references unknown handler offset %d"
                        % (code_item.offset, handler_off)
                    )
                handlers = [
                    ExceptionHandler(
                        resolve_type(type_idx) if type_idx is not None else None,
                        label_for(address_),
                    )
                    for type_idx, address_ in handler.handlers
                ]
                impl.try_blocks.append(
                    TryBlock(label_for(start_addr), label_for(start_addr + insn_count), handlers)
                )

        impl._address_to_index = index_by_address
        impl.code_units = address
        impl.layout()
        impl._relocate_debug_items()
        return impl

    def _relocate_debug_items(self) -> None:
        """Attach debug items to instruction indexes so they survive edits."""
        if not self.debug_info or not self._index_to_address:
            return
        addresses = self._index_to_address
        for item in self.debug_info.items:
            position = bisect.bisect_right(addresses, item.address) - 1
            item.location_index = position if position >= 0 else 0

    def refresh_debug_addresses(self) -> None:
        if not self.debug_info:
            return
        for item in self.debug_info.items:
            if item.location_index is not None:
                item.address = self.address_of_index(item.location_index)

    # ------------------------------------------------------------------
    # analysis helpers
    # ------------------------------------------------------------------
    def instruction_offsets(self) -> List[int]:
        """Byte offset of every instruction inside the code item."""
        self.layout()
        return [instruction.address * 2 for instruction in self._instructions]

    def iter_with_offsets(self) -> Iterator[Tuple[int, Instruction]]:
        self.layout()
        for instruction in self._instructions:
            yield instruction.address * 2, instruction

    def find_payloads(self) -> List[Instruction]:
        return [instruction for instruction in self._instructions if instruction.is_payload]

    def switch_for_payload(self, payload: Instruction) -> Optional[Instruction]:
        """The ``packed-switch``/``sparse-switch``/``fill-array-data`` using ``payload``.

        Payload relative offsets are encoded against the *switch instruction*, so
        decoders and text dumps need this back reference.  It is resolved through
        the payload address computed by :meth:`layout`.
        """
        address = getattr(payload, "address", None)
        if address is None:
            return None
        switch = self._switch_by_payload.get(address)
        if switch is not None:
            return switch
        # layout() may have been invalidated by an edit; rebuild the mapping once
        self.layout()
        return self._switch_by_payload.get(address)

    def referenced_labels(self) -> List[Label]:
        seen: Dict[int, Label] = {}
        for instruction in self._instructions:
            label = instruction.target_label
            if isinstance(label, Label):
                seen[id(label)] = label
            if isinstance(instruction, (PackedSwitchPayload, SparseSwitchPayload)):
                for target in instruction.targets:
                    if isinstance(target, Label):
                        seen[id(target)] = target
        for block in self.try_blocks:
            seen[id(block.start_label)] = block.start_label
            seen[id(block.end_label)] = block.end_label
            for handler in block.handlers:
                seen[id(handler.handler_label)] = handler.handler_label
        return list(seen.values())

    def __repr__(self) -> str:
        return "<MethodImplementation regs=%d insns=%d tries=%d>" % (
            self.register_count,
            len(self._instructions),
            len(self.try_blocks),
        )


def _resolve_type_index(value: Any, type_index: Optional[Callable[[str], int]]) -> Optional[int]:
    """Turn an exception handler type (descriptor string or index) into an index."""
    if value is None:
        return None
    if isinstance(value, int):
        return value
    if type_index is None:
        raise InstructionError(
            "try/catch handler type %r is a descriptor; pass type_index to encode it" % (value,)
        )
    return type_index(value)


def _handler_offsets(handlers: Sequence[CatchHandler]) -> Dict[int, int]:
    """Byte offset of each handler relative to the encoded handler list start.

    ``handler_off`` counts from the beginning of ``encoded_catch_handler_list``,
    which starts with the uleb128 handler count, so the first handler is at
    ``len(uleb128(len(handlers)))``.
    """
    offsets: Dict[int, int] = {}
    position = len(encode_uleb128(len(handlers)))
    for index, handler in enumerate(handlers):
        offsets[index] = position
        position += len(handler.to_bytes())
    return offsets


def _handler_offset_map(code_item: CodeItem) -> Dict[int, CatchHandler]:
    """Map ``handler_off`` values to parsed handlers for a code item."""
    result: Dict[int, CatchHandler] = {}
    if not code_item.tries:
        return result
    insns_size = code_item.insns_size
    padding = 2 if (insns_size & 1) else 0
    list_start = 16 + insns_size * 2 + padding + len(code_item.tries) * 8
    raw = code_item.raw
    if raw is None:
        # fall back: assume handlers appear in file order (best effort)
        for offset, handler in zip(sorted({t[2] for t in code_item.tries}), code_item.handlers):
            result[offset] = handler
        return result
    size, pos = read_uleb128(raw, list_start, len(raw))
    for _ in range(size):
        offset = pos - list_start
        handler, pos = _read_catch_handler(raw, pos, len(raw))
        result[offset] = handler
    return result
