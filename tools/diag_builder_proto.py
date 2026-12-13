"""Diagnostic: why a builder method proto is missing from the pool."""
import sys

sys.path.insert(0, "/workspace")

import pydex

builder = pydex.DexBuilder()
cls = builder.add_class("Lcom/example/Probe;", superclass="Ljava/lang/Object;")
method = cls.add_method("answer", "I", (), access_flags=0x9)
method.set_body(
    [pydex.Instruction.of("const/16", A=0, lit=42), pydex.Instruction.of("return", A=0)],
    register_count=1,
)
print("method proto:", method.proto, repr(method.proto), "hash", hash(method.proto))
print("pool protos:", [(repr(p), hash(p), p == method.proto) for p in builder.pools.protos.items])
print("method ref:", method.ref, "ref.proto:", repr(method.ref.proto))
print("pool methods:", builder.pools.methods.items)
for ref in builder.pools.methods.items:
    print("  ref proto:", repr(ref.proto), "equal:", ref.proto == method.proto)
