"""Diagnostic: check goto widening passes."""
import sys

sys.path.insert(0, "/workspace")

from pydex.code import MethodImplementation
from pydex.instruction import Instruction

method = MethodImplementation(1)
method.instructions.append(Instruction.of("goto"))
for _ in range(30000):
    method.instructions.append(Instruction.of("nop"))
method.instructions[0].target_label = method.new_label(30000)
method.instructions.append(Instruction.of("return-void"))

method.layout()
print("pass 0:", method.instructions[0].name, "delta", method.instructions[0].target_label.position)
for attempt in range(6):
    changed = method._align_payloads()
    widened = method._widen_pass()
    method.layout()
    print(
        "pass %d: align=%s widen=%s -> %s size=%d target=%d"
        % (attempt, changed, widened, method.instructions[0].name,
           method.instructions[0].instruction_code_units(),
           method.instructions[0].target_label.position)
    )
    if not changed and not widened:
        break

data = method.assemble()
print("first bytes:", data[:6].hex(), "opcode", data[0])
print("decoded name:", MethodImplementation.from_code_item(
    __import__("pydex.code", fromlist=["CodeItem"]).CodeItem.from_bytes(
        method.assemble_code_item(), 0)).instructions[0].name)
