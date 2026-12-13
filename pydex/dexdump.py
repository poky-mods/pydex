"""Deterministic textual dump of a DEX file, byte compatible with the Java
reference dumper (``reference/javaref/src/RefDump.java``).

The format is line oriented and tab separated so the Python port and dexlib2 can
be compared with a plain ``diff``::

    HEADER api=29 classes=1129 methods=7327 ...
    CLASS <type> <accessFlags> <superclass> <sourceFile> <interfaces>
    FIELD <class> <name> <type> <flags> <initialValue>
    METHOD <class> <name> <params> <return> <flags> <registerCount|->
    INSN <address> <name>(<format>) <codeUnits> <operands...>
    TRY <start> <count> <handlerType|*> <handlerAddress>
    DEBUG <ItemName> <codeAddress> <payload>

Only standard library modules are used, so this doubles as a regression tool.
"""
from __future__ import annotations

from typing import Iterable, List, Optional, TextIO

from .code import MethodImplementation
from .debug import EndLocal, EpilogueBegin, LineNumber, PrologueEnd, RestartLocal, SetSourceFile, StartLocal
from .dexfile import DexFile
from .instruction import Instruction

__all__ = ["dump_dex", "dump_method", "describe_instruction"]


def _join(values: Iterable[object]) -> str:
    return ",".join(str(value) for value in values)


def _nullable(value: Optional[object]) -> str:
    """Render an optional field the way the Java reference dump does."""
    return "null" if value is None else str(value)


def escape_string(value: str) -> str:
    """Escape a string exactly like dexlib2's ``StringUtils.escapeString``.

    Printable ASCII is kept (with ``'``, ``"`` and ``\\`` backslash escaped),
    ``\\n``/``\\r``/``\\t`` get short escapes and everything else - including all
    non-ASCII characters - is written as ``\\uXXXX`` for its UTF-16 code unit.
    """
    parts = []
    for unit in _utf16_units(value):
        if 0x20 <= unit < 0x7F:
            if unit in (0x27, 0x22, 0x5C):
                parts.append("\\")
            parts.append(chr(unit))
        elif unit == 0x0A:
            parts.append("\\n")
        elif unit == 0x0D:
            parts.append("\\r")
        elif unit == 0x09:
            parts.append("\\t")
        else:
            parts.append("\\u%04x" % unit)
    return "".join(parts)


def _utf16_units(value: str) -> List[int]:
    """UTF-16 code units of ``value`` (lone surrogates preserved)."""
    encoded = value.encode("utf-16-le", "surrogatepass")
    return [int.from_bytes(encoded[index:index + 2], "little") for index in range(0, len(encoded), 2)]


def _format_value(value) -> str:
    """Render an encoded value exactly like dexlib2's ``DexFormatter``."""
    from .values import (
        AnnotationValue,
        ArrayValue,
        EnumValue,
        FieldValue,
        MethodHandleValue,
        MethodTypeValue,
        MethodValue,
        PrimitiveValue,
        StringValue,
        TypeValue,
        VALUE_BOOLEAN,
        VALUE_BYTE,
        VALUE_CHAR,
        VALUE_DOUBLE,
        VALUE_FLOAT,
        VALUE_INT,
        VALUE_LONG,
        VALUE_NULL,
        VALUE_SHORT,
    )

    if value is None:
        return "null"
    if isinstance(value, PrimitiveValue):
        vt = value.value_type
        if vt == VALUE_NULL:
            return "null"
        if vt == VALUE_BOOLEAN:
            return "true" if value.value else "false"
        if vt in (VALUE_BYTE, VALUE_SHORT, VALUE_CHAR, VALUE_INT, VALUE_LONG):
            return "0x%x" % value.value
        if vt == VALUE_FLOAT:
            return _java_float(value.value)
        if vt == VALUE_DOUBLE:
            return _java_double(value.value)
        return str(value.value)
    if isinstance(value, TypeValue):
        return _formatter_type(value.value)
    if isinstance(value, StringValue):
        return '"%s"' % escape_string(value.value)
    if isinstance(value, (FieldValue, EnumValue)):
        return value.value.descriptor
    if isinstance(value, MethodValue):
        return value.value.descriptor
    if isinstance(value, MethodTypeValue):
        return value.value.descriptor
    if isinstance(value, MethodHandleValue):
        handle = value.value
        target = handle.field if handle.field is not None else handle.method
        return "%s@%s" % (handle.name, target.descriptor if target is not None else "null")
    if isinstance(value, ArrayValue):
        return "{" + ", ".join(_format_value(item) for item in value.values) + "}"
    if isinstance(value, AnnotationValue):
        annotation = value.value
        elements = ", ".join(
            "%s=%s" % (element.name, _format_value(element.value)) for element in annotation.elements
        )
        return "Annotation[%s%s]" % (_formatter_type(annotation.type), (", " + elements) if elements else "")
    return str(value)


def _formatter_type(descriptor: str) -> str:
    """``DexFormatter.writeType`` keeps the descriptor form for annotations."""
    return descriptor


def _java_decimal(value: float) -> str:
    """Format a finite double the way Java's ``Double.toString`` does.

    Java uses the shortest round-tripping digits (as Python's ``repr`` does) but
    a different presentation: plain decimal for ``1e-3 <= |v| < 1e7`` and
    computerized scientific notation with a capital ``E`` otherwise.
    """
    value = float(value)
    if value != value:
        return "NaN"
    if value == float("inf"):
        return "Infinity"
    if value == float("-inf"):
        return "-Infinity"
    if value == 0.0:
        return "-0.0" if str(value)[0] == "-" else "0.0"

    sign = "-" if value < 0 else ""
    text = repr(abs(value))
    if "e" in text or "E" in text:
        mantissa, exponent = text.lower().split("e")
        exponent = int(exponent)
    else:
        mantissa, exponent = text, 0
    if "." in mantissa:
        whole, fraction = mantissa.split(".")
    else:
        whole, fraction = mantissa, ""
    digits = (whole + fraction).lstrip("0")
    # decimal exponent of the leading digit
    leading_zeros = len(whole + fraction) - len((whole + fraction).lstrip("0"))
    point_position = len(whole) - leading_zeros + exponent
    digits = digits.rstrip("0") or "0"
    if not digits.strip("0"):
        return sign + "0.0"

    if 1e-3 <= abs(value) < 1e7:
        if point_position <= 0:
            return sign + "0." + "0" * (-point_position) + digits
        if point_position >= len(digits):
            return sign + digits + "0" * (point_position - len(digits)) + ".0"
        return sign + digits[:point_position] + "." + digits[point_position:]
    exponent10 = point_position - 1
    body = digits[0] + "." + (digits[1:] or "0")
    return "%s%sE%d" % (sign, body, exponent10)


def _java_float(value: float) -> str:
    """Java ``Float.toString``: shortest round-trip digits for a 32-bit float."""
    import struct

    value = struct.unpack("<f", struct.pack("<f", float(value)))[0]
    if value != value:
        return "NaN"
    if value == float("inf"):
        return "Infinity"
    if value == float("-inf"):
        return "-Infinity"
    # shortest representation that round-trips through float32
    for precision in range(1, 10):
        candidate = "%.*g" % (precision, value)
        if struct.unpack("<f", struct.pack("<f", float(candidate)))[0] == value:
            break
    text = candidate
    if "e" in text:
        mantissa, exponent = text.split("e")
        exponent = int(exponent)
    else:
        mantissa, exponent = text, 0
    if "." not in mantissa:
        mantissa += ".0"
    if 1e-3 <= abs(value) < 1e7:
        return mantissa if exponent == 0 else _java_decimal(value)
    return _java_decimal(value)


def _java_double(value: float) -> str:
    """Java ``Double.toString`` compatible rendering."""
    return _java_decimal(value)


def describe_instruction(instruction: Instruction) -> str:
    """Describe one instruction exactly like the Java reference dumper."""
    if instruction.is_payload:
        return _describe_payload(instruction)

    parts: List[str] = [
        "%s(%s)" % (instruction.name, instruction.format.name),
        str(instruction.instruction_code_units()),
    ]
    operands = instruction.operands
    fmt = instruction.format.name

    if fmt in ("Format3rc", "Format4rcc"):
        parts.append("start=%d" % operands.get("C", 0))
        parts.append("count=%d" % operands.get("A", 0))
    elif fmt in ("Format35c", "Format45cc", "Format35mi", "Format35ms"):
        parts.append("count=%d" % operands.get("A", 0))
        names = ("C", "D", "E", "F", "G")
        for position in range(min(operands.get("A", 0), 5)):
            parts.append("r%d=%d" % (position, operands.get(names[position], 0)))
    else:
        if "A" in operands:
            parts.append("A=%d" % operands["A"])
        if "B" in operands:
            parts.append("B=%d" % operands["B"])
        if "C" in operands and fmt == "Format23x":
            parts.append("C=%d" % operands["C"])

    if "target" in operands and fmt in ("Format10t", "Format20t", "Format21t", "Format22t", "Format30t", "Format31t"):
        parts.append("offset=%d" % operands["target"])
    if "lit" in operands:
        parts.append("lit=%d" % operands["lit"])
    if "index" in operands:
        reference = _describe_reference(instruction)
        parts.append("ref=%s" % ("null" if reference is None else reference))
    return "\t".join(parts)


def _describe_reference(instruction: Instruction):
    """Resolve an instruction's pool reference to its string form."""
    dex = _CURRENT_DEX
    index = instruction.operands.get("index")
    if index is None:
        return None
    reference_type = instruction.opcode.reference_type
    if dex is None:
        return "#%d" % index
    if reference_type == "STRING":
        # dexlib2 ReferenceUtil.getReferenceString renders strings quoted+escaped
        return '"%s"' % escape_string(dex.strings.get(index))
    if reference_type == "TYPE":
        return dex.types.get(index)
    if reference_type == "FIELD":
        return dex.fields.get(index).descriptor
    if reference_type == "METHOD":
        return dex.methods.get(index).descriptor
    if reference_type == "METHOD_PROTO":
        return dex.protos.get(index).descriptor
    if reference_type == "CALL_SITE":
        return "call_site@%d" % index
    if reference_type == "METHOD_HANDLE":
        return "method_handle@%d" % index
    return "#%d" % index


def _describe_payload(instruction: Instruction) -> str:
    name = instruction.name
    if name == "packed-switch-payload" or name == "sparse-switch-payload":
        parts = ["%s(%s)" % (name, instruction.format.name), str(instruction.instruction_code_units())]
        entries = instruction.entries if name == "sparse-switch-payload" else list(
            zip(instruction.keys, instruction.targets)
        )
        # dexlib2 appends "elements=N" then " key:offset" separated by spaces
        elements = ["elements=%d" % len(entries)]
        for key, target in entries:
            offset = target if isinstance(target, int) else target.position - _payload_base
            elements.append("%d:%d" % (key, offset))
        parts.append(" ".join(elements))
        return "\t".join(parts)
    parts = ["%s(%s)" % (name, instruction.format.name), str(instruction.instruction_code_units())]
    parts.append("width=%d" % instruction.element_width)
    parts.append("values=" + "".join("%d," % value for value in instruction.elements))
    return "\t".join(parts)


def _debug_name(item) -> str:
    """dexlib2 exposes immutable debug items; mirror those class names."""
    if isinstance(item, LineNumber):
        return "ImmutableLineNumber"
    if isinstance(item, StartLocal):
        return "ImmutableStartLocal"
    if isinstance(item, EndLocal):
        return "ImmutableEndLocal"
    if isinstance(item, RestartLocal):
        return "ImmutableRestartLocal"
    if isinstance(item, SetSourceFile):
        return "ImmutableSetSourceFile"
    if isinstance(item, PrologueEnd):
        return "ImmutablePrologueEnd"
    if isinstance(item, EpilogueBegin):
        return "ImmutableEpilogueBegin"
    return type(item).__name__


def _debug_payload(item) -> str:
    """Payload column of a ``DEBUG`` line.

    Mirrors ``RefDump.describeDebug`` exactly: only line numbers and start-local
    declarations carry a payload, everything else is empty.  ``None`` renders as
    the literal ``null`` because that is what Java string concatenation does.
    """
    if isinstance(item, LineNumber):
        return str(item.line)
    if isinstance(item, StartLocal):
        return "%d|%s|%s|%s" % (
            item.register,
            _nullable(item.name),
            _nullable(item.type),
            _nullable(item.signature),
        )
    return ""


_CURRENT_DEX: Optional[DexFile] = None
_payload_base = 0


def dump_method(implementation: MethodImplementation, out: TextIO) -> None:
    """Write the INSN/TRY/DEBUG lines of a method body."""
    global _payload_base
    implementation.layout()
    for instruction in implementation.instructions:
        switch = implementation.switch_for_payload(instruction) if instruction.is_payload else None
        _payload_base = switch.address if switch is not None else 0
        out.write("INSN\t%d\t%s\n" % (instruction.address, describe_instruction(instruction)))
    for block in implementation.try_blocks:
        for handler in block.handlers:
            out.write(
                "TRY\t%d\t%d\t%s\t%d\n"
                % (
                    block.start_address,
                    block.length,
                    handler.exception_type if handler.exception_type else "*",
                    handler.handler_label.position,
                )
            )
    if implementation.debug_info:
        # dexlib2 stops at the address of the last instruction; events beyond it
        # exist in the item but are not part of the exposed debug item stream.
        last_address = implementation.instructions[-1].address if implementation.instructions else -1
        for item in implementation.debug_info.visible_items(last_address):
            out.write(
                "DEBUG\t%s\t%d\t%s\n"
                % (_debug_name(item), item.address, _debug_payload(item))
            )


def dump_dex(dex: DexFile, out: TextIO, full: bool = False) -> None:
    """Write a complete dump of ``dex`` to ``out``."""
    global _CURRENT_DEX
    _CURRENT_DEX = dex
    method_count = 0
    field_count = 0
    for class_def in dex.classes:
        method_count += len(class_def.methods)
        field_count += len(class_def.fields)

    out.write(
        "HEADER api=%d classes=%d methods=%d fields=%d strings=%d types=%d protos=%d fileSize=%d\n"
        % (
            29,
            len(dex.classes),
            method_count,
            field_count,
            len(dex.strings),
            len(dex.types),
            len(dex.protos),
            len(dex.data),
        )
    )

    for class_def in dex.classes:
        out.write(
            "CLASS\t%s\t%d\t%s\t%s\t%s\n"
            % (
                class_def.class_type,
                class_def.access_flags,
                _nullable(class_def.superclass),
                _nullable(class_def.source_file),
                _join(class_def.interfaces),
            )
        )
        for field in class_def.fields:
            value = None
            if field.is_static:
                static_values = class_def.static_values
                try:
                    position = class_def.static_fields.index(field)
                except ValueError:
                    position = -1
                if 0 <= position < len(static_values):
                    value = static_values[position]
            out.write(
                "FIELD\t%s\t%s\t%s\t%d\t%s\n"
                % (
                    field.class_type,
                    field.name,
                    field.type,
                    field.access_flags,
                    _format_value(value),
                )
            )
        for method in class_def.methods:
            implementation = method.implementation()
            out.write(
                "METHOD\t%s\t%s\t%s\t%s\t%d\t%s\n"
                % (
                    method.class_type,
                    method.name,
                    _join(method.parameters),
                    method.return_type,
                    method.access_flags,
                    "-" if implementation is None else implementation.register_count,
                )
            )
            if implementation is None or not full:
                continue
            dump_method(implementation, out)
