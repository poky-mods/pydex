"""Static analysis over decoded DEX methods.

Everything here works on plain Python objects produced by
:mod:`pydex.code`, so it is reusable by a DEX-to-C++ compiler (dex2c) or by an
inspection tool:

* :func:`analyze_method` - register usage (read/written), outgoing calls,
  fields touched, string constants, basic blocks and the control flow graph;
* :func:`registers_used` - the ``[0, N)`` register range a body touches, which
  is what a code generator needs to allocate locals;
* :func:`build_call_graph` - who calls whom, plus reverse edges and roots;
* :func:`find_override` - resolve a virtual/interface method to the concrete
  implementations in a dex file;
* :func:`dex_statistics` - aggregate counts used by the CLI and reports.

Only intra-method control flow is analysed (no data flow), which keeps every
routine linear in the number of instructions.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, Iterator, List, NamedTuple, Optional, Sequence, Set, Tuple

from .classdef import DexClassDef, DexMethod
from .code import ExceptionHandler, Label, MethodImplementation, TryBlock
from .dexfile import DexFile
from .instruction import Instruction, PackedSwitchPayload, SparseSwitchPayload
from .opcodes import by_name

__all__ = [
    "InstructionUse",
    "BasicBlock",
    "ControlFlowGraph",
    "MethodAnalysis",
    "CallGraph",
    "analyze_method",
    "registers_used",
    "iter_instruction_uses",
    "build_call_graph",
    "find_override",
    "dex_statistics",
    "PROLOGUE_OPCODES",
]


class InstructionUse(NamedTuple):
    """How a single instruction uses registers and pools."""

    index: int
    instruction: Instruction
    registers_read: Tuple[int, ...]
    registers_written: Tuple[int, ...]


#: Opcodes that start a new basic block when they are the target of a branch.
_BLOCK_TERMINATORS = frozenset(
    (
        "goto",
        "goto/16",
        "goto/32",
        "if-eq",
        "if-ne",
        "if-lt",
        "if-ge",
        "if-gt",
        "if-le",
        "if-eqz",
        "if-nez",
        "if-ltz",
        "if-gez",
        "if-gtz",
        "if-lez",
        "packed-switch",
        "sparse-switch",
        "throw",
        "return",
        "return-void",
        "return-wide",
        "return-object",
    )
)

#: Opcodes that begin a method prologue and can shift parameter registers.
PROLOGUE_OPCODES = frozenset(("move-exception",))


def _register_operands(instruction: Instruction) -> Tuple[int, ...]:
    """All register operands of an instruction, in DEX order."""
    fmt = instruction.format.name
    operands = instruction.operands
    if fmt in ("Format35c", "Format45cc", "Format35mi", "Format35ms"):
        count = operands.get("A", 0)
        packed = (
            operands.get("C", 0),
            operands.get("D", 0),
            operands.get("E", 0),
            operands.get("F", 0),
            operands.get("G", 0),
        )
        return tuple(packed[:count])
    if fmt in ("Format3rc", "Format4rcc", "Format3rmi", "Format3rms"):
        count = operands.get("A", 0)
        first = operands.get("C", 0)
        return tuple(range(first, first + count))
    return tuple(
        operands[name] for name in ("A", "B", "C", "D", "E", "F", "G") if name in operands
    )


def iter_instruction_uses(implementation: MethodImplementation) -> Iterator[InstructionUse]:
    """Yield register read/write sets for each instruction of ``implementation``."""
    for index, instruction in enumerate(implementation.instructions):
        if instruction.is_payload:
            yield InstructionUse(index, instruction, (), ())
            continue
        name = instruction.name
        fmt = instruction.format.name
        registers = _register_operands(instruction)
        opcode = instruction.opcode

        reads: Tuple[int, ...] = registers
        writes: Tuple[int, ...] = ()

        if name in ("move-result", "move-result-wide", "move-result-object", "move-exception"):
            reads, writes = (), registers[:1]
        elif name in ("return", "return-wide", "return-object", "throw", "monitor-enter", "monitor-exit"):
            reads, writes = registers, ()
        elif name.startswith("move"):
            if fmt in ("Format12x", "Format22x", "Format32x"):
                reads, writes = registers[1:2], registers[:1]
            else:
                reads, writes = (), registers[:1]
        elif name in (
            "const",
            "const/4",
            "const/16",
            "const/high16",
            "const-wide",
            "const-wide/16",
            "const-wide/32",
            "const-wide/high16",
            "const-string",
            "const-string/jumbo",
            "const-class",
            "const-method-handle",
            "const-method-type",
        ):
            reads, writes = (), registers[:1]
        elif name.startswith("cmp") or name.startswith("aget"):
            reads = registers[1:]
            writes = registers[:1]
        elif name.startswith("aput"):
            reads, writes = registers, ()
        elif name.startswith("iget") or name.startswith("sget"):
            reads = registers[1:]
            writes = registers[:1]
        elif name.startswith("iput") or name.startswith("sput"):
            reads, writes = registers, ()
        elif name.startswith("invoke-"):
            reads, writes = registers, ()
        elif name.startswith("new-instance") or name.startswith("new-array"):
            reads, writes = registers[1:], registers[:1]
        elif name == "filled-new-array" or name.startswith("filled-new-array"):
            reads, writes = registers, ()
        elif name.startswith("if-"):
            reads, writes = registers, ()
        elif name.startswith("goto"):
            reads, writes = (), ()
        elif name in ("nop", "packed-switch", "sparse-switch", "fill-array-data"):
            reads, writes = (registers[:1] if name in ("packed-switch", "sparse-switch", "fill-array-data") else ()), ()
        elif name.startswith("check-cast") or name.startswith("instance-of"):
            reads = registers
            writes = registers[:1] if name.startswith("instance-of") else ()
        elif name.startswith("array-length"):
            reads, writes = registers[1:], registers[:1]
        elif name.startswith("neg-") or name.startswith("not-") or name.startswith("int-to-") or name.startswith(
            ("long-to-", "float-to-", "double-to-", "byte-to-", "char-to-", "short-to-")
        ):
            reads, writes = registers[1:], registers[:1]
        elif opcode.sets_register:
            reads, writes = registers[1:], registers[:1]
        yield InstructionUse(index, instruction, tuple(reads), tuple(writes))


def registers_used(implementation: MethodImplementation) -> int:
    """Highest register index touched by the body, plus one.

    This is the number of registers a generated method (e.g. a dex2c C++
    function) must declare, even if ``register_count`` in the code item is
    larger.
    """
    highest = -1
    for use in iter_instruction_uses(implementation):
        for register in use.registers_read + use.registers_written:
            if register > highest:
                highest = register
    return highest + 1


# ----------------------------------------------------------------------
# control flow
# ----------------------------------------------------------------------
class BasicBlock:
    """A maximal straight-line instruction sequence."""

    __slots__ = ("start", "end", "index", "label", "successors", "predecessors", "terminator")

    def __init__(self, start: int, end: int, index: int) -> None:
        self.start = start          # code unit address (inclusive)
        self.end = end              # code unit address (exclusive)
        self.index = index
        self.label: Optional[Label] = None
        self.successors: List[int] = []
        self.predecessors: List[int] = []
        self.terminator: Optional[Instruction] = None

    @property
    def size(self) -> int:
        return self.end - self.start

    def __repr__(self) -> str:
        return "<BasicBlock #%d 0x%x-0x%x>" % (self.index, self.start, self.end)


class ControlFlowGraph:
    """Basic blocks of one method plus their edges."""

    __slots__ = ("blocks", "entry", "exits", "address_to_block")

    def __init__(self) -> None:
        self.blocks: List[BasicBlock] = []
        self.entry: Optional[BasicBlock] = None
        self.exits: List[BasicBlock] = []
        self.address_to_block: Dict[int, int] = {}

    def block_at(self, address: int) -> Optional[BasicBlock]:
        index = self.address_to_block.get(address)
        return self.blocks[index] if index is not None else None

    def __len__(self) -> int:
        return len(self.blocks)

    def __iter__(self) -> Iterator[BasicBlock]:
        return iter(self.blocks)

    def __repr__(self) -> str:
        return "<ControlFlowGraph blocks=%d>" % len(self.blocks)


def _build_cfg(implementation: MethodImplementation) -> ControlFlowGraph:
    implementation.layout()
    instructions = implementation.instructions
    if not instructions:
        return ControlFlowGraph()

    # 1. leaders: entry, branch targets and instruction after a terminator
    leaders: Set[int] = {instructions[0].address}
    for instruction in instructions:
        name = instruction.name
        label = instruction.target_label
        if label is not None and not instruction.is_payload:
            leaders.add(label.position)
        if isinstance(instruction, (PackedSwitchPayload, SparseSwitchPayload)):
            for target in instruction.targets:
                if isinstance(target, Label):
                    leaders.add(target.position)
        if name in _BLOCK_TERMINATORS:
            leaders.add(instruction.next_address)
    for block in implementation.try_blocks:
        leaders.add(block.start_address)
        for handler in block.handlers:
            leaders.add(handler.handler_label.position)

    # drop leaders that do not start an instruction
    valid = {instruction.address for instruction in instructions}
    leaders = {address for address in leaders if address in valid}
    leaders.add(instructions[0].address)

    # 2. split into blocks
    cfg = ControlFlowGraph()
    ordered = sorted(leaders)
    starts = ordered
    for position, start in enumerate(starts):
        end = starts[position + 1] if position + 1 < len(starts) else implementation.code_units
        block = BasicBlock(start, end, position)
        cfg.blocks.append(block)
        cfg.address_to_block[start] = position

    # 3. terminators and edges
    by_address = {instruction.address: instruction for instruction in instructions}
    for block in cfg.blocks:
        cursor = block.start
        last: Optional[Instruction] = None
        while cursor < block.end:
            instruction = by_address.get(cursor)
            if instruction is None:
                break
            last = instruction
            if instruction.name in _BLOCK_TERMINATORS:
                block.end = instruction.next_address
                break
            cursor = instruction.next_address
        block.terminator = last
        if last is None:
            continue
        name = last.name
        if name.startswith("goto"):
            if last.target_label is not None:
                _add_edge(cfg, block, last.target_label.position)
        elif name.startswith("if-") or name in ("packed-switch", "sparse-switch"):
            if last.target_label is not None:
                if name in ("packed-switch", "sparse-switch"):
                    payload = _payload_at(implementation, last)
                    if payload is not None:
                        for target in payload.targets:
                            if isinstance(target, Label):
                                _add_edge(cfg, block, target.position)
                else:
                    _add_edge(cfg, block, last.target_label.position)
            _add_edge(cfg, block, last.next_address)
        elif name in ("return", "return-void", "return-wide", "return-object", "throw"):
            cfg.exits.append(block)
        else:
            _add_edge(cfg, block, last.next_address)

    cfg.entry = cfg.blocks[0] if cfg.blocks else None
    return cfg


def _add_edge(cfg: ControlFlowGraph, block: BasicBlock, address: int) -> None:
    target = cfg.address_to_block.get(address)
    if target is None:
        return
    if target not in block.successors:
        block.successors.append(target)
    if block.index not in cfg.blocks[target].predecessors:
        cfg.blocks[target].predecessors.append(block.index)


def _payload_at(implementation: MethodImplementation, switch: Instruction) -> Optional[Instruction]:
    label = switch.target_label
    if label is None:
        return None
    for instruction in implementation.instructions:
        if instruction.is_payload and instruction.address == label.position:
            return instruction
    return None


# ----------------------------------------------------------------------
# per method analysis
# ----------------------------------------------------------------------
class MethodAnalysis:
    """Result of :func:`analyze_method`."""

    __slots__ = (
        "method",
        "implementation",
        "cfg",
        "instructions",
        "register_count",
        "registers_used",
        "registers_read",
        "registers_written",
        "calls",
        "fields_read",
        "fields_written",
        "types_used",
        "strings",
        "try_blocks",
        "has_switch",
        "has_invoke",
        "instruction_count",
        "bytecode_size",
    )

    def __init__(self) -> None:
        self.method: Optional[DexMethod] = None
        self.implementation: Optional[MethodImplementation] = None
        self.cfg: Optional[ControlFlowGraph] = None
        self.instructions: List[Instruction] = []
        self.register_count = 0
        self.registers_used = 0
        self.registers_read: Set[int] = set()
        self.registers_written: Set[int] = set()
        self.calls: List[str] = []
        self.fields_read: List[str] = []
        self.fields_written: List[str] = []
        self.types_used: List[str] = []
        self.strings: List[str] = []
        self.try_blocks = 0
        self.has_switch = False
        self.has_invoke = False
        self.instruction_count = 0
        self.bytecode_size = 0

    def as_dict(self) -> Dict[str, Any]:
        return {
            "method": self.method.ref.descriptor if self.method else None,
            "register_count": self.register_count,
            "registers_used": self.registers_used,
            "instructions": self.instruction_count,
            "bytecode_size": self.bytecode_size,
            "basic_blocks": len(self.cfg) if self.cfg else 0,
            "calls": list(self.calls),
            "fields_read": list(self.fields_read),
            "fields_written": list(self.fields_written),
            "types_used": list(self.types_used),
            "strings": list(self.strings),
            "try_blocks": self.try_blocks,
            "has_switch": self.has_switch,
        }

    def __repr__(self) -> str:
        return "<MethodAnalysis insns=%d blocks=%d calls=%d>" % (
            self.instruction_count,
            len(self.cfg) if self.cfg else 0,
            len(self.calls),
        )


def analyze_method(method: DexMethod, dex: Optional[DexFile] = None, cfg: bool = True) -> MethodAnalysis:
    """Analyse one method: registers, calls, field/type/string usage, CFG."""
    analysis = MethodAnalysis()
    analysis.method = method
    implementation = method.implementation()
    analysis.implementation = implementation
    if implementation is None:
        return analysis
    implementation.layout()
    analysis.instructions = implementation.instructions
    analysis.register_count = implementation.register_count
    analysis.instruction_count = len(implementation.instructions)
    analysis.bytecode_size = implementation.code_units * 2
    analysis.try_blocks = len(implementation.try_blocks)
    analysis.registers_used = registers_used(implementation)

    source = dex if dex is not None else getattr(method, "dexfile", None)
    for use in iter_instruction_uses(implementation):
        analysis.registers_read.update(use.registers_read)
        analysis.registers_written.update(use.registers_written)
        instruction = use.instruction
        if instruction.is_payload:
            continue
        name = instruction.name
        if name.startswith("invoke-"):
            analysis.has_invoke = True
            if source is not None and "index" in instruction.operands:
                analysis.calls.append(source.methods.get(instruction.operands["index"]).descriptor)
        elif name in ("packed-switch", "sparse-switch"):
            analysis.has_switch = True
        if source is not None and "index" in instruction.operands:
            reference_type = instruction.opcode.reference_type
            index = instruction.operands["index"]
            if reference_type == "FIELD":
                descriptor = source.fields.get(index).descriptor
                if name.startswith("iget") or name.startswith("sget"):
                    analysis.fields_read.append(descriptor)
                else:
                    analysis.fields_written.append(descriptor)
            elif reference_type == "TYPE":
                analysis.types_used.append(source.types.get(index))
            elif reference_type == "STRING":
                analysis.strings.append(source.strings.get(index))

    if cfg:
        analysis.cfg = _build_cfg(implementation)
    return analysis


# ----------------------------------------------------------------------
# call graph
# ----------------------------------------------------------------------
class CallGraph:
    """Call graph of a whole DEX file (or APK)."""

    __slots__ = ("edges", "reverse", "roots")

    def __init__(self) -> None:
        #: caller descriptor -> list of callee descriptors
        self.edges: Dict[str, List[str]] = {}
        #: callee descriptor -> list of caller descriptors
        self.reverse: Dict[str, List[str]] = {}
        #: methods that are never called from within the dex
        self.roots: List[str] = []

    # ------------------------------------------------------------------
    def callers_of(self, descriptor: str) -> List[str]:
        return self.reverse.get(descriptor, [])

    def callees_of(self, descriptor: str) -> List[str]:
        return self.edges.get(descriptor, [])

    def add(self, caller: str, callee: str) -> None:
        callees = self.edges.setdefault(caller, [])
        if callee not in callees:
            callees.append(callee)
        callers = self.reverse.setdefault(callee, [])
        if caller not in callers:
            callers.append(caller)

    def reachable_from(self, roots: Iterable[str]) -> Set[str]:
        """Transitive closure of callees starting at ``roots``."""
        seen: Set[str] = set()
        stack = list(roots)
        while stack:
            descriptor = stack.pop()
            if descriptor in seen:
                continue
            seen.add(descriptor)
            stack.extend(self.edges.get(descriptor, ()))
        return seen

    def __len__(self) -> int:
        return len(self.edges)

    def __repr__(self) -> str:
        return "<CallGraph methods=%d edges=%d>" % (
            len(self.edges),
            sum(len(value) for value in self.edges.values()),
        )


def build_call_graph(dex: DexFile, include_external: bool = True) -> CallGraph:
    """Build a call graph for every method body in ``dex``."""
    graph = CallGraph()
    defined = set()
    for class_def in dex.classes:
        for method in class_def.methods:
            defined.add(method.ref.descriptor)
    for class_def in dex.classes:
        for method in class_def.methods:
            implementation = method.implementation()
            if implementation is None:
                continue
            caller = method.ref.descriptor
            graph.edges.setdefault(caller, [])
            for instruction in implementation.instructions:
                if not instruction.name.startswith("invoke-"):
                    continue
                index = instruction.operands.get("index")
                if index is None:
                    continue
                callee = dex.methods.get(index).descriptor
                if not include_external and callee not in defined:
                    continue
                graph.add(caller, callee)
    graph.roots = [descriptor for descriptor in graph.edges if not graph.reverse.get(descriptor)]
    return graph


def find_override(dex: DexFile, class_type: str, name: str,
                  parameters: Sequence[str]) -> List[DexMethod]:
    """Find concrete implementations of a virtual method in subclasses.

    Walks every class, follows the superclass chain and returns the methods that
    override ``class_type->name(params)``.
    """
    target = None
    base = dex.get_class(class_type)
    if base is not None:
        target = base.find_method(name, parameters)
    results: List[DexMethod] = []
    for class_def in dex.classes:
        method = class_def.find_method(name, parameters)
        if method is None or method is target:
            continue
        superclass = class_def.superclass
        depth = 0
        while superclass and depth < 64:
            if superclass == class_type:
                results.append(method)
                break
            parent = dex.get_class(superclass)
            superclass = parent.superclass if parent is not None else None
            depth += 1
    return results


def dex_statistics(dex: DexFile) -> Dict[str, Any]:
    """Aggregate statistics used by reports and the CLI."""
    classes = 0
    interfaces = 0
    enums = 0
    annotations = 0
    methods = 0
    native_methods = 0
    abstract_methods = 0
    code_items = 0
    instructions = 0
    bytecode_bytes = 0
    try_blocks = 0
    switches = 0
    invokes = 0
    register_total = 0

    for class_def in dex.classes:
        classes += 1
        if class_def.is_interface:
            interfaces += 1
        if class_def.is_enum:
            enums += 1
        if class_def.is_annotation:
            annotations += 1
        for method in class_def.methods:
            methods += 1
            if method.is_native:
                native_methods += 1
            if method.is_abstract:
                abstract_methods += 1
            code_item = method.code_item()
            if code_item is None:
                continue
            code_items += 1
            try_blocks += code_item.tries_size
            implementation = method.implementation()
            if implementation is None:
                continue
            register_total += implementation.register_count
            for instruction in implementation.instructions:
                instructions += 1
                bytecode_bytes += instruction.instruction_code_units() * 2
                if instruction.name in ("packed-switch", "sparse-switch"):
                    switches += 1
                elif instruction.name.startswith("invoke-"):
                    invokes += 1

    return {
        "classes": classes,
        "interfaces": interfaces,
        "enums": enums,
        "annotations": annotations,
        "methods": methods,
        "native_methods": native_methods,
        "abstract_methods": abstract_methods,
        "fields": dex.header.field_ids_size,
        "code_items": code_items,
        "instructions": instructions,
        "bytecode_bytes": bytecode_bytes,
        "try_blocks": try_blocks,
        "switches": switches,
        "invokes": invokes,
        "strings": len(dex.strings),
        "types": len(dex.types),
        "protos": len(dex.protos),
        "method_refs": len(dex.methods),
        "method_handles": len(dex.method_handles),
        "call_sites": len(dex.call_sites),
        "bytes": len(dex.data),
        "average_registers": (register_total / code_items) if code_items else 0.0,
    }
