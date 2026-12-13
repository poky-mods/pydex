"""Diagnostic: inspect switch payload offsets through assemble/decode."""
import sys

sys.path.insert(0, "/workspace")

from pydex.code import CodeItem, MethodImplementation
from pydex.instruction import Instruction, PackedSwitchPayload


def dump(title, impl):
    impl.layout()
    print(title)
    for index, insn in enumerate(impl.instructions):
        print(
            "  %2d addr=%2d %-24s %s"
            % (index, insn.address, insn.name, insn.operands)
        )
    print("  labels:", {id(l): (l.index, l.position) for l in impl.referenced_labels()})
    print("  try/code_units:", impl.code_units)


method = MethodImplementation(1)
switch = Instruction.of("packed-switch", A=0)
payload = PackedSwitchPayload(1, [method.new_label(3), method.new_label(4)])
method.instructions.extend(
    [switch, Instruction.of("nop"), payload, Instruction.of("return-void"), Instruction.of("return-void")]
)
switch.target_label = method.new_label(2)
method.assemble()
dump("after assemble", method)

data = method.assemble_code_item()
item = CodeItem.from_bytes(data, 0)
print("code units:", item.insns_size)
decoded = MethodImplementation.from_code_item(item)
dump("decoded", decoded)
for insn in decoded.instructions:
    if insn.is_payload:
        print("payload targets:", [t.position for t in insn.targets])
