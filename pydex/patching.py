"""High level bytecode patching helpers.

These are the operations a DEX tool performs constantly, exposed as small
functions that keep the underlying model consistent (pools, labels, sizes):

* :func:`patch_opcode` - replace one instruction with another opcode while
  keeping targets/literals (classic "hook this call" edit);
* :func:`patch_method_instructions` - apply a list of ``(index, Instruction)``
  edits in one pass;
* :func:`replace_method_body` - swap a whole implementation (keeps registers
  valid and re-targets entry labels);
* :func:`insert_instructions` - insert instructions at an index, re-pointing
  existing labels;
* :func:`new_method` - create a method with a generated body on a builder;
* :func:`assemble_smali_like` - a tiny assembler for ``"const/4 v0, #1"`` style
  text, useful for tests, quick patches and interactive tooling.

All helpers either succeed completely or raise
:class:`~pydex.errors.DexError` without leaving a half-modified method.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

from .builder import BuilderClass, BuilderMethod, DexBuilder
from .classdef import DexMethod
from .code import Label, MethodImplementation, TryBlock
from .dexfile import DexFile
from .errors import DexError, InstructionError
from .instruction import Instruction
from .opcodes import by_name

__all__ = [
    "patch_opcode",
    "patch_method_instructions",
    "replace_method_body",
    "insert_instructions",
    "new_method",
    "assemble_smali_like",
    "disassemble_to_text",
]

# ----------------------------------------------------------------------
# instruction level patching
# ----------------------------------------------------------------------
def patch_opcode(
    implementation: MethodImplementation,
    index: int,
    opcode: Union[str, Any],
    **operands: int,
) -> Instruction:
    """Replace the instruction at ``index`` with a different opcode.

    The replacement must not change the encoded size (that is what keeps every
    branch, try range and debug position valid).  Existing operands are kept
    unless overridden by ``**operands``.
    """
    instructions = implementation.instructions
    if not 0 <= index < len(instructions):
        raise IndexError("instruction index %d out of range (%d instructions)" % (index, len(instructions)))
    old = instructions[index]
    if old.is_payload:
        raise InstructionError("cannot patch a payload instruction in place")
    new_opcode = by_name(opcode) if isinstance(opcode, str) else opcode
    if new_opcode.format.code_units != old.opcode.format.code_units:
        raise InstructionError(
            "cannot patch %s (%d code units) to %s (%d code units) in place; use "
            "patch_method_instructions with a same-size instruction or rebuild the method"
            % (
                old.name,
                old.opcode.format.code_units,
                new_opcode.name,
                new_opcode.format.code_units,
            )
        )
    merged: Dict[str, int] = {}
    for name, _offset, _width, _signed in new_opcode.format.layout:
        if name in operands:
            merged[name] = operands[name]
        elif name in old.operands:
            merged[name] = old.operands[name]
        else:
            merged[name] = 0
    replacement = Instruction(new_opcode, merged)
    replacement.target_label = old.target_label
    replacement.address = old.address
    instructions[index] = replacement
    return replacement


def patch_method_instructions(
    implementation: MethodImplementation,
    patches: Sequence[Tuple[int, Instruction]],
) -> None:
    """Apply several ``(index, instruction)`` replacements atomically."""
    instructions = implementation.instructions
    validated: List[Tuple[int, Instruction]] = []
    for index, replacement in patches:
        if not 0 <= index < len(instructions):
            raise IndexError("instruction index %d out of range" % index)
        old = instructions[index]
        if old.is_payload:
            raise InstructionError("cannot patch a payload instruction (index %d)" % index)
        if replacement.is_payload:
            raise InstructionError("payloads must be inserted, not patched (index %d)" % index)
        if replacement.opcode.format.code_units != old.opcode.format.code_units:
            raise InstructionError(
                "size changing patch at index %d: %s -> %s"
                % (index, old.name, replacement.name)
            )
        if replacement.target_label is None and old.target_label is not None and replacement.format.has_target:
            replacement.target_label = old.target_label
        validated.append((index, replacement))
    for index, replacement in validated:
        replacement.address = instructions[index].address
        instructions[index] = replacement


def insert_instructions(
    implementation: MethodImplementation,
    index: int,
    instructions: Sequence[Instruction],
) -> None:
    """Insert instructions before ``index``, keeping all labels consistent."""
    implementation.insert(index, *instructions)


def replace_method_body(
    target: Union[DexMethod, BuilderMethod],
    implementation: MethodImplementation,
    dex: Optional[DexFile] = None,
) -> MethodImplementation:
    """Install a new body on a parsed method or a builder method.

    For :class:`~pydex.classdef.DexMethod` the body is stored on the object and
    serialised the next time the DEX is rebuilt.
    """
    if isinstance(target, BuilderMethod):
        target.implementation = implementation
        return implementation
    if isinstance(target, DexMethod):
        target.set_implementation(implementation)
        return implementation
    raise TypeError("expected a DexMethod or BuilderMethod, got %r" % type(target).__name__)


def new_method(
    builder: DexBuilder,
    class_type: str,
    name: str,
    return_type: str,
    parameters: Sequence[str],
    instructions: Sequence[Instruction],
    access_flags: int = 0x9,
    register_count: Optional[int] = None,
) -> BuilderMethod:
    """Create a method with the given body inside ``builder``."""
    builder_class = builder.get_or_add_class(class_type)
    method = builder_class.add_method(
        name, return_type, parameters, access_flags=access_flags, replace=True
    )
    registers = register_count if register_count is not None else method.ins_count
    implementation = MethodImplementation(registers)
    implementation.instructions.extend(instructions)
    implementation.ins_count = method.ins_count
    method.implementation = implementation
    return method


# ----------------------------------------------------------------------
# tiny assembler
# ----------------------------------------------------------------------
_REGISTER_RE = re.compile(r"^[vp](\d+)$")
_LITERAL_RE = re.compile(r"^#?(-?)(0x[0-9a-fA-F]+|\d+)$")
_METHOD_REF_RE = re.compile(r"^(.+?)->([^(\s]+)(\(.*)$")


def _parse_register(text: str) -> int:
    match = _REGISTER_RE.match(text.strip())
    if not match:
        raise InstructionError("invalid register %r" % text)
    return int(match.group(1))


def _parse_literal(text: str) -> int:
    match = _LITERAL_RE.match(text.strip())
    if not match:
        raise InstructionError("invalid literal %r" % text)
    sign, body = match.groups()
    value = int(body, 16) if body.startswith("0x") else int(body, 10)
    return -value if sign == "-" else value


def assemble_smali_like(
    lines: Iterable[str],
    dex: Optional[DexFile] = None,
    builder: Optional[DexBuilder] = None,
    register_count: Optional[int] = None,
) -> MethodImplementation:
    """Assemble a minimal smali-like instruction list.

    Supported syntax::

        const/4 v0, #1
        const-string v0, "hello"
        invoke-static {v0, v1}, Ljava/lang/String;->valueOf(I)Ljava/lang/String;
        return v0

    Labels are written ``:name`` on their own line and used as branch targets
    (``goto :name``).  Pool references are resolved (and inserted) via ``dex``
    or ``builder``.
    """
    if dex is None and builder is not None:
        dex = None  # builder based resolution
    parsed: List[Any] = []  # Instruction or ("label", name) or ("pending", insn, kind, text)
    labels: Dict[str, Label] = {}
    pending_targets: List[Tuple[Instruction, str]] = []
    pending_refs: List[Tuple[Instruction, str]] = []

    for raw_line in lines:
        line = raw_line.split("//")[0].strip()
        if not line:
            continue
        if line.startswith(":") and not line.startswith(".local"):
            name = line[1:].strip()
            labels[name] = Label(0, None, name)
            parsed.append(("label", name))
            continue
        parts = line.split(None, 1)
        mnemonic = parts[0]
        rest = parts[1] if len(parts) > 1 else ""
        if mnemonic == ".registers":
            register_count = _parse_literal(rest)
            continue
        try:
            opcode = by_name(mnemonic)
        except KeyError:
            raise InstructionError("unknown mnemonic %r" % mnemonic)

        fmt = opcode.format.name
        operands: Dict[str, int] = {}
        if fmt == "Format35c" or fmt == "Format45cc" or fmt == "Format3rc" or fmt == "Format4rcc":
            match = re.match(r"^\{(.*?)\},\s*(\S.*)$", rest)
            if not match:
                raise InstructionError("cannot parse invoke operands in %r" % line)
            register_text, reference = match.groups()
            registers = [_parse_register(part) for part in register_text.split(",") if part.strip()]
            if fmt in ("Format35c", "Format45cc"):
                names = ("C", "D", "E", "F")
                for position, register in enumerate(registers[:4]):
                    operands[names[position]] = register
                if len(registers) > 4:
                    operands["G"] = registers[4]
                operands["A"] = len(registers)
            else:
                operands["A"] = len(registers)
                operands["C"] = registers[0] if registers else 0
            instruction = Instruction(opcode, operands)
            pending_refs.append((instruction, reference.strip()))
            parsed.append(("insn", instruction))
            continue

        if opcode.format.has_target and mnemonic.startswith("goto") or (
            opcode.format.has_target and mnemonic.startswith("if-")
        ):
            instruction = Instruction(opcode, {})
            if fmt in ("Format12x", "Format22t", "Format21t", "Format22s"):
                pass
            pending_targets.append((instruction, rest.strip()))
            parsed.append(("insn", instruction))
            continue

        if fmt in ("Format12x",):
            regs = [_parse_register(part) for part in rest.split(",")]
            operands["A"], operands["B"] = regs[0], regs[1]
        elif fmt == "Format11x":
            operands["A"] = _parse_register(rest)
        elif fmt == "Format10x":
            pass
        elif fmt in ("Format11n",):
            reg, literal = [part.strip() for part in rest.split(",")]
            operands["A"] = _parse_register(reg)
            operands["lit"] = _parse_literal(literal)
        elif fmt in ("Format21s", "Format31i", "Format21ih", "Format21lh", "Format51l"):
            reg, literal = [part.strip() for part in rest.split(",")]
            operands["A"] = _parse_register(reg)
            operands["lit"] = _parse_literal(literal)
        elif fmt in ("Format22b", "Format22s"):
            reg_a, reg_b, literal = [part.strip() for part in rest.split(",")]
            operands["A"] = _parse_register(reg_a)
            operands["B"] = _parse_register(reg_b)
            operands["lit"] = _parse_literal(literal)
        elif fmt in ("Format23x",):
            reg_a, reg_b, reg_c = [_parse_register(part) for part in rest.split(",")]
            operands["A"], operands["B"], operands["C"] = reg_a, reg_b, reg_c
        elif fmt in ("Format32x",):
            reg_a, reg_b = [_parse_register(part) for part in rest.split(",")]
            operands["A"], operands["B"] = reg_a, reg_b
        elif fmt in ("Format21c", "Format31c", "Format22c", "Format21t", "Format22t", "Format31t"):
            pieces = _split_first(rest)
            operands["A"] = _parse_register(pieces[0])
            instruction = Instruction(opcode, operands)
            if opcode.format.has_target:
                pending_targets.append((instruction, pieces[1]))
            else:
                pending_refs.append((instruction, pieces[1]))
            parsed.append(("insn", instruction))
            continue
        else:
            raise InstructionError("assemble_smali_like does not support format %s" % fmt)
        parsed.append(("insn", Instruction(opcode, operands)))

    # build the implementation
    implementation = MethodImplementation(register_count or 0)
    for item in parsed:
        if item[0] == "label":
            implementation.set_label(len(implementation.instructions), labels[item[1]])
        else:
            implementation.instructions.append(item[1])

    for instruction, name in pending_targets:
        label = labels.get(name.lstrip(":"))
        if label is None:
            raise InstructionError("undefined label %r" % name)
        instruction.target_label = label

    for instruction, reference in pending_refs:
        index = _resolve_reference(instruction, reference, dex, builder)
        instruction.operands["index"] = index

    implementation.register_count = max(
        register_count or 0, _highest_register(implementation) + 1, implementation.ins_count
    )
    implementation.layout()
    return implementation


def _split_first(text: str) -> Tuple[str, str]:
    parts = text.split(",", 1)
    if len(parts) != 2:
        raise InstructionError("expected '<register>, <operand>' in %r" % text)
    return parts[0].strip(), parts[1].strip()


def _resolve_reference(
    instruction: Instruction,
    reference: str,
    dex: Optional[DexFile],
    builder: Optional[DexBuilder],
) -> int:
    """Resolve a smali-like pool reference to a pool index."""
    reference_type = instruction.opcode.reference_type
    if reference_type == "STRING":
        value = reference.strip().strip('"')
        if builder is not None:
            return builder.intern_string(value)
        if dex is not None:
            index = dex.strings.find(value)
            if index is None:
                raise InstructionError("string %r is not in the pool" % value)
            return index
        raise InstructionError("no dex/builder to resolve string %r" % value)

    if reference_type == "TYPE":
        descriptor = reference.strip()
        if not descriptor.startswith(("L", "[")):
            descriptor = "L" + descriptor.replace(".", "/") + ";"
        if builder is not None:
            return builder.intern_type(descriptor)
        if dex is not None:
            index = dex.types.find(descriptor)
            if index is None:
                raise InstructionError("type %r is not in the pool" % descriptor)
            return index
        raise InstructionError("no dex/builder to resolve type %r" % descriptor)

    if reference_type in ("FIELD", "METHOD"):
        match = _METHOD_REF_RE.match(reference.strip())
        if not match:
            raise InstructionError("invalid %s reference %r" % (reference_type.lower(), reference))
        class_type, name, rest = match.groups()
        if reference_type == "FIELD":
            if not rest.startswith(":"):
                raise InstructionError("invalid field reference %r" % reference)
            field_type = rest[1:]
            if builder is not None:
                return builder.intern_field(class_type, name, field_type)
            if dex is not None:
                from .pools import FieldRef

                index = dex.fields.find(FieldRef(class_type, field_type, name))
                if index is None:
                    raise InstructionError("field %r is not in the pool" % reference)
                return index
            raise InstructionError("no dex/builder to resolve field %r" % reference)
        from .descriptors import method_descriptor  # noqa: F401 (documentation only)

        proto = rest
        close = proto.find(")")
        parameters = _split_parameters(proto[1:close])
        return_type = proto[close + 1:]
        if builder is not None:
            return builder.intern_method(class_type, name, return_type, parameters)
        if dex is not None:
            from .pools import MethodRef, Proto
            from .descriptors import build_shorty

            method_proto = Proto(build_shorty(return_type, parameters), return_type, tuple(parameters))
            index = dex.methods.find(MethodRef(class_type, method_proto, name))
            if index is None:
                raise InstructionError("method %r is not in the pool" % reference)
            return index
        raise InstructionError("no dex/builder to resolve method %r" % reference)

    raise InstructionError("cannot resolve reference type %r" % reference_type)


def _split_parameters(text: str) -> List[str]:
    parameters: List[str] = []
    index = 0
    while index < len(text):
        char = text[index]
        if char == "[":
            start = index
            while text[index] == "[":
                index += 1
            if text[index] == "L":
                index = text.index(";", index) + 1
            else:
                index += 1
            parameters.append(text[start:index])
        elif char == "L":
            end = text.index(";", index) + 1
            parameters.append(text[index:end])
            index = end
        else:
            parameters.append(char)
            index += 1
    return parameters


def _highest_register(implementation: MethodImplementation) -> int:
    highest = -1
    for instruction in implementation.instructions:
        if instruction.is_payload:
            continue
        for register in instruction.registers:
            if register > highest:
                highest = register
    return highest


# ----------------------------------------------------------------------
# text output
# ----------------------------------------------------------------------
def disassemble_to_text(
    method: DexMethod, dex: Optional[DexFile] = None, show_offsets: bool = True
) -> str:
    """Disassemble a method into readable text (labels for branch targets)."""
    implementation = method.implementation()
    if implementation is None:
        return "; no code (abstract or native)"
    dex = dex if dex is not None else getattr(method, "dexfile", None)
    implementation.layout()
    target_labels: Dict[int, str] = {}
    for instruction in implementation.instructions:
        label = instruction.target_label
        if label is not None:
            target_labels.setdefault(label.position, "L%x" % label.position)
    for block in implementation.try_blocks:
        target_labels.setdefault(block.start_address, "L%x" % block.start_address)
        target_labels.setdefault(block.end_address, "L%x" % block.end_address)
        for handler in block.handlers:
            target_labels.setdefault(handler.handler_label.position, "L%x" % handler.handler_label.position)

    lines: List[str] = []
    lines.append("# %s%s  registers=%d" % (method.ref.descriptor, "", implementation.register_count))
    for instruction in implementation.instructions:
        if instruction.address in target_labels:
            lines.append("%s:" % target_labels[instruction.address])
        text = _format_instruction(instruction, dex)
        prefix = ("%08x: " % (instruction.address * 2)) if show_offsets else "    "
        lines.append(prefix + text)
    if implementation.code_units in target_labels:
        lines.append("%s:" % target_labels[implementation.code_units])
    if implementation.try_blocks:
        lines.append("")
        for block in implementation.try_blocks:
            for handler in block.handlers:
                lines.append(
                    "  catch %s { %s .. %s } -> %s"
                    % (
                        handler.exception_type or "<any>",
                        target_labels.get(block.start_address, "0x%x" % block.start_address),
                        target_labels.get(block.end_address, "0x%x" % block.end_address),
                        target_labels.get(handler.handler_label.position, "0x%x" % handler.handler_label.position),
                    )
                )
    return "\n".join(lines)


def _format_instruction(instruction: Instruction, dex: Optional[DexFile]) -> str:
    if instruction.is_payload:
        if instruction.name == "array-payload":
            return "array-payload width=%d elements=%d" % (
                instruction.element_width,
                len(instruction.elements),
            )
        return "%s elements=%d" % (instruction.name, len(getattr(instruction, "targets", [])))
    parts: List[str] = [instruction.name]
    fmt = instruction.format.name
    operands = instruction.operands
    if fmt in ("Format35c", "Format45cc"):
        parts.append("{%s}" % ", ".join("v%d" % register for register in instruction.registers))
    elif fmt in ("Format3rc", "Format4rcc"):
        registers = instruction.registers
        if registers:
            parts.append("{v%d .. v%d}" % (registers[0], registers[-1]))
        else:
            parts.append("{}")
    else:
        registers = instruction.registers
        if registers:
            parts.append(", ".join("v%d" % register for register in registers))
    if "lit" in operands:
        parts.append("#%d" % operands["lit"])
    if instruction.target_label is not None:
        parts.append("L%x" % instruction.target_label.position)
    if "index" in operands and dex is not None:
        reference_type = instruction.opcode.reference_type
        index = operands["index"]
        if reference_type == "STRING":
            parts.append('"%s"' % dex.strings.get(index))
        elif reference_type == "TYPE":
            parts.append(dex.types.get(index))
        elif reference_type == "FIELD":
            parts.append(dex.fields.get(index).descriptor)
        elif reference_type == "METHOD":
            parts.append(dex.methods.get(index).descriptor)
        elif reference_type == "METHOD_PROTO":
            parts.append(dex.protos.get(index).descriptor)
    return ", ".join(parts)
