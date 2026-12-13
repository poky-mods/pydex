"""Type descriptor helpers shared by the parser, writer, analysis and CLI.

A *type descriptor* is the DEX representation of a Java type:

======  ================================
``V``   void
``Z``   boolean, ``B`` byte, ``S`` short, ``C`` char, ``I`` int, ``J`` long
``F``   float, ``D`` double
``L...;`` reference type, e.g. ``Ljava/lang/String;``
``[...`` array, e.g. ``[I``
======  ================================
"""
from __future__ import annotations

from typing import Iterable, List, Sequence, Tuple

from .errors import DexFormatError

__all__ = [
    "is_wide",
    "is_reference",
    "is_primitive",
    "register_size",
    "parameter_register_count",
    "shorty_char",
    "build_shorty",
    "descriptor_to_java",
    "java_to_descriptor",
    "package_of",
    "simple_name",
    "split_field_descriptor",
    "method_descriptor",
    "WIDE_TYPES",
    "PRIMITIVE_DESCRIPTORS",
]

WIDE_TYPES = frozenset(("J", "D"))
PRIMITIVE_DESCRIPTORS = {
    "V": "void",
    "Z": "boolean",
    "B": "byte",
    "S": "short",
    "C": "char",
    "I": "int",
    "J": "long",
    "F": "float",
    "D": "double",
}


def is_primitive(descriptor: str) -> bool:
    return len(descriptor) == 1 and descriptor in PRIMITIVE_DESCRIPTORS


def is_wide(descriptor: str) -> bool:
    """True for ``long``/``double``, which occupy two registers/words."""
    return descriptor in WIDE_TYPES


def is_reference(descriptor: str) -> bool:
    return descriptor.startswith("L") or descriptor.startswith("[")


def register_size(descriptor: str) -> int:
    """Number of 32 bit registers a value of this type occupies."""
    return 2 if is_wide(descriptor) else (0 if descriptor == "V" else 1)


def parameter_register_count(parameters: Iterable[str]) -> int:
    """Number of parameter registers (``long``/``double`` count as two)."""
    return sum(register_size(parameter) for parameter in parameters)


def shorty_char(descriptor: str) -> str:
    """The ``shorty`` character for a type descriptor."""
    if not descriptor:
        raise DexFormatError("empty type descriptor")
    if descriptor[0] == "[":
        return "L"
    if descriptor in PRIMITIVE_DESCRIPTORS:
        return descriptor
    if descriptor[0] == "L" and descriptor.endswith(";"):
        return "L"
    raise DexFormatError("invalid type descriptor %r" % descriptor)


def build_shorty(return_type: str, parameters: Sequence[str]) -> str:
    """Build the ``proto_id_item.shorty`` string."""
    return shorty_char(return_type) + "".join(shorty_char(p) for p in parameters)


def descriptor_to_java(descriptor: str) -> str:
    """Convert a descriptor to a Java-like name (arrays keep ``[]``)."""
    dims = 0
    while descriptor.startswith("["):
        dims += 1
        descriptor = descriptor[1:]
    if descriptor in PRIMITIVE_DESCRIPTORS:
        base = PRIMITIVE_DESCRIPTORS[descriptor]
    elif descriptor.startswith("L") and descriptor.endswith(";"):
        base = descriptor[1:-1].replace("/", ".")
    else:
        return descriptor
    return base + "[]" * dims


def java_to_descriptor(name: str) -> str:
    """Convert a Java-like name back to a descriptor."""
    dims = 0
    while name.endswith("[]"):
        dims += 1
        name = name[:-2]
    for descriptor, java in PRIMITIVE_DESCRIPTORS.items():
        if java == name:
            return "[" * dims + descriptor
    return "[" * dims + "L" + name.replace(".", "/") + ";"


def package_of(class_descriptor: str) -> str:
    """``Ljava/lang/String;`` -> ``java.lang``."""
    if not class_descriptor.startswith("L") or not class_descriptor.endswith(";"):
        return ""
    internal = class_descriptor[1:-1]
    return internal.rsplit("/", 1)[0].replace("/", ".") if "/" in internal else ""


def simple_name(class_descriptor: str) -> str:
    """``Ljava/lang/String;`` -> ``String``."""
    if not class_descriptor.startswith("L") or not class_descriptor.endswith(";"):
        return class_descriptor
    internal = class_descriptor[1:-1]
    return internal.rsplit("/", 1)[-1].replace("$", ".")


def split_field_descriptor(descriptor: str) -> Tuple[str, str]:
    """Split a field descriptor into ``(class, name)`` if it is qualified."""
    if "." in descriptor:
        cls, name = descriptor.rsplit(".", 1)
        return cls, name
    return "", descriptor


def method_descriptor(return_type: str, parameters: Sequence[str]) -> str:
    """Build the ``(params)ret`` descriptor."""
    return "(%s)%s" % ("".join(parameters), return_type)
