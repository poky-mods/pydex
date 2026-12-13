"""PyDex - a pure Python DEX/APK manipulation library.

PyDex is an independent, dependency free Python port of the DEX engineering
toolkit behind ``dexlib2`` (the Google-maintained ``google/smali`` fork).  It
parses, verifies, edits and rebuilds Dalvik executables and the APK files that
contain them, using nothing but the Python standard library.

Quick start
-----------
::

    import pydex

    # read
    dex = pydex.DexFile.from_file("classes.dex")
    print(dex.summary())
    for cls in dex.classes:
        for method in cls.methods:
            impl = method.implementation()          # decoded, editable bytecode
            for insn in impl.instructions:
                print(insn.name, insn.operands)

    # edit a single instruction in place (constant folding, hooking, ...)
    impl = dex.get_class("Lcom/example/Check;").find_method("isPro").implementation()
    impl.replace(0, pydex.Instruction.of("const/4", A=0, lit=1))

    # rebuild: layout preserving (byte identical when untouched)...
    patched = dex.to_bytes()

    # ...or a full canonical rebuild after structural changes
    builder = pydex.DexBuilder.from_dexfile(dex)
    builder.get_or_add_class("Lcom/example/Extra;").add_method(
        "answer", "I", (), access_flags=0x9
    ).set_body([pydex.Instruction.of("const/16", A=0, lit=42),
                pydex.Instruction.of("return", A=0)], register_count=1)
    new_dex = builder.to_bytes()

    # APKs / multidex
    apk = pydex.ApkFile.from_file("app.apk")
    print(apk.dex_names, apk.summary())

Public modules
--------------
``pydex.dexfile``      read-only DEX model and integrity verification
``pydex.builder``      mutable DEX model (classes, fields, methods, pools)
``pydex.writer``       canonical and layout preserving serialisation
``pydex.instruction``  instruction model and every DEX instruction format
``pydex.opcodes``      opcode/format tables (generated from dexlib2 sources)
``pydex.code``         code items, labels, try/catch, register layout
``pydex.debug``        debug info state machine
``pydex.values``       encoded values, annotations, call sites, method handles
``pydex.apk``          APK (zip) container with multidex support
``pydex.analysis``     control flow, register usage, call graph, statistics
``pydex.patching``     high level bytecode patching helpers
``pydex.cli``          ``python -m pydex`` command line toolkit
"""
from __future__ import annotations

__version__ = "1.1.0"
__author__ = "PyDex contributors"

# ----------------------------------------------------------------------
# core model
# ----------------------------------------------------------------------
from .errors import (
    ApkError,
    DexContext,
    DexError,
    DexFormatError,
    DexParseError,
    DexWriteError,
    InstructionError,
    PoolOverflowError,
    UnsupportedFeatureError,
    VerificationError,
)
from .header import (
    DEX_CONTAINER_VERSION,
    HEADER_SIZE_V41,
    DexHeader,
    compute_checksum,
    compute_signature,
    header_size_for_version,
)
from .reader import DexBuffer
from .leb128 import encode_sleb128, encode_uleb128, read_sleb128, read_uleb128
from .mutf8 import decode_mutf8, encode_mutf8
from .descriptors import (
    build_shorty,
    descriptor_to_java,
    java_to_descriptor,
    parameter_register_count,
    register_size,
)
from .opcodes import (
    ALL_OPCODES,
    FORMAT_BY_NAME,
    Format,
    Opcode,
    by_name,
    by_value,
)
from .instruction import (
    ArrayPayload,
    Instruction,
    LabelRef,
    PackedSwitchPayload,
    SparseSwitchPayload,
    encode_instruction,
    parse_instruction,
)
from .pools import FieldRef, MethodPool, MethodRef, Proto
from .values import (
    Annotation,
    AnnotationElement,
    AnnotationSet,
    AnnotationsDirectory,
    ArrayValue,
    CallSite,
    EncodedValue,
    EnumValue,
    FieldValue,
    MethodHandle,
    MethodHandleValue,
    MethodTypeValue,
    MethodValue,
    PrimitiveValue,
    StringValue,
    TypeValue,
)
from .debug import (
    DebugInfo,
    EndLocal,
    EpilogueBegin,
    LineNumber,
    PrologueEnd,
    RestartLocal,
    SetSourceFile,
    StartLocal,
)
from .code import (
    CatchHandler,
    CodeItem,
    ExceptionHandler,
    Label,
    MethodImplementation,
    TryBlock,
    compute_outs_size,
)
from .classdef import ACCESS_FLAGS, DexClassDef, DexField, DexMethod, access_flags_to_string
from .dexfile import DexFile, Issue, MapItem, open_dex
from .container import DexContainer, is_dex_container, open_container
from .builder import BuilderClass, BuilderField, BuilderMethod, DexBuilder, MutablePool
from .writer import DexWriter, PreservingDexWriter

# ----------------------------------------------------------------------
# containers and tooling
# ----------------------------------------------------------------------
from .apk import ApkFile, DexEntry, MultiDexFile
from .analysis import (
    BasicBlock,
    CallGraph,
    ControlFlowGraph,
    MethodAnalysis,
    analyze_method,
    build_call_graph,
    dex_statistics,
    find_override,
    iter_instruction_uses,
    registers_used,
)
from .patching import (
    assemble_smali_like,
    insert_instructions,
    new_method,
    patch_method_instructions,
    patch_opcode,
    replace_method_body,
)

__all__ = [
    "__version__",
    # errors
    "DexError", "DexFormatError", "DexParseError", "DexWriteError", "InstructionError",
    "PoolOverflowError", "VerificationError", "ApkError", "UnsupportedFeatureError", "DexContext",
    # low level
    "DexBuffer", "DexHeader", "compute_checksum", "compute_signature",
    "HEADER_SIZE_V41", "DEX_CONTAINER_VERSION", "header_size_for_version",
    "DexContainer", "is_dex_container", "open_container",
    "read_uleb128", "read_sleb128", "encode_uleb128", "encode_sleb128",
    "decode_mutf8", "encode_mutf8",
    "build_shorty", "descriptor_to_java", "java_to_descriptor",
    "parameter_register_count", "register_size",
    # opcodes / instructions
    "Opcode", "Format", "by_name", "by_value", "ALL_OPCODES", "FORMAT_BY_NAME",
    "Instruction", "parse_instruction", "encode_instruction", "LabelRef",
    "PackedSwitchPayload", "SparseSwitchPayload", "ArrayPayload",
    # pools / values
    "Proto", "FieldRef", "MethodRef", "MethodPool",
    "EncodedValue", "PrimitiveValue", "StringValue", "TypeValue", "FieldValue",
    "MethodValue", "EnumValue", "MethodTypeValue", "MethodHandleValue", "ArrayValue",
    "Annotation", "AnnotationElement", "AnnotationSet", "AnnotationsDirectory",
    "MethodHandle", "CallSite",
    # debug / code
    "DebugInfo", "LineNumber", "StartLocal", "EndLocal", "RestartLocal",
    "SetSourceFile", "PrologueEnd", "EpilogueBegin",
    "CodeItem", "CatchHandler", "ExceptionHandler", "TryBlock", "Label",
    "MethodImplementation", "compute_outs_size",
    # classes / files
    "DexClassDef", "DexField", "DexMethod", "ACCESS_FLAGS", "access_flags_to_string",
    "DexFile", "Issue", "MapItem", "open_dex",
    "DexBuilder", "BuilderClass", "BuilderField", "BuilderMethod", "MutablePool",
    "DexWriter", "PreservingDexWriter",
    # containers / tooling
    "ApkFile", "DexEntry", "MultiDexFile",
    "ControlFlowGraph", "BasicBlock", "MethodAnalysis", "CallGraph",
    "analyze_method", "build_call_graph", "dex_statistics", "find_override",
    "registers_used", "iter_instruction_uses",
    "patch_method_instructions", "patch_opcode", "replace_method_body",
    "insert_instructions", "new_method", "assemble_smali_like",
]
