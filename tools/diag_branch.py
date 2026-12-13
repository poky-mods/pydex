"""Diagnostic: conditional branch round-trip."""
import sys

sys.path.insert(0, "/workspace")

from pydex.code import CodeItem, MethodImplementation
from pydex.instruction import Instruction

method = MethodImplementation(2)
method.instructions.extend(
    [
        Instruction.of("if-eqz", A=0),
        Instruction.of("return-void"),
        Instruction.of("return-void"),
    ]
)
method.instructions[0].target_label = method.new_label(2)
method.layout()
print("label position:", method.instructions[0].target_label.position)
print("addresses:", [i.address for i in method.instructions])

data = method.assemble()
print("insns:", data.hex())

item = CodeItem.from_bytes(method.assemble_code_item(), 0)
decoded = MethodImplementation.from_code_item(item)
for index, insn in enumerate(decoded.instructions):
    label = insn.target_label
    print(index, insn.name, insn.operands, "label index/pos:",
          (label.index, label.position) if label else None)
print("impl labels:", {k: [l.index for l in v] for k, v in decoded._labels.items()})
