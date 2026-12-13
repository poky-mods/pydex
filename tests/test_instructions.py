"""Tests for the instruction codec.

Covers every opcode known to the table (encode -> decode -> compare), the
register packing quirks of the invoke formats, branch/target semantics and the
three payload kinds.
"""
from __future__ import annotations

import unittest

from support import PROJECT_ROOT  # noqa: F401  (adds the project to sys.path)

from pydex.code import Label, MethodImplementation
from pydex.errors import InstructionError
from pydex.instruction import (
    ArrayPayload,
    Instruction,
    PackedSwitchPayload,
    SparseSwitchPayload,
    encode_instruction,
    parse_instruction,
)
from pydex.opcodes import ALL_OPCODES, by_name, by_value


def _sample_operands(opcode):
    """Deterministic, format appropriate operand values for one opcode."""
    operands = {}
    index = 0
    for name, _offset, width, _signed in opcode.format.layout:
        if name == "index":
            operands[name] = 1
        elif name == "index2":
            operands[name] = 2
        elif name == "lit":
            operands[name] = 1 if width <= 8 else (1 << (width - 1)) - 1
        elif name == "target":
            operands[name] = 0
        else:
            operands[name] = 1
        index += 1
    return operands


class InstructionCodecTests(unittest.TestCase):
    #: opcodes whose literal is exposed shifted, so it must stay aligned
    SHIFTED_LITERALS = {
        "const/high16": 0x12340000,
        "const-wide/high16": 0x1234000000000000,
    }

    def test_every_opcode_roundtrips(self):
        """Encode and decode each non-payload opcode and compare operands."""
        checked = 0
        for opcode in ALL_OPCODES:
            if opcode.is_payload:
                continue
            with self.subTest(opcode=opcode.name):
                operands = _sample_operands(opcode)
                if opcode.name in self.SHIFTED_LITERALS:
                    operands["lit"] = self.SHIFTED_LITERALS[opcode.name]
                instruction = Instruction(opcode, operands)
                data = encode_instruction(instruction, position=0)
                self.assertEqual(len(data), opcode.format.code_units * 2,
                                 "encoded size mismatch for %s" % opcode.name)
                decoded = parse_instruction(data, 0)
                self.assertEqual(decoded.opcode.value, opcode.value)
                self.assertEqual(decoded.operands, operands,
                                 "operand mismatch for %s" % opcode.name)
                checked += 1
        self.assertGreater(checked, 200, "opcode table should cover the full Dalvik set")

    def test_unknown_opcode_rejected(self):
        from pydex.errors import InstructionError

        with self.assertRaises(InstructionError):
            parse_instruction(b"\xff\xff", 0)

    def test_truncated_instruction_rejected(self):
        from pydex.errors import InstructionError

        data = encode_instruction(Instruction.of("const/16", A=0, lit=5), 0)
        with self.assertRaises(InstructionError):
            parse_instruction(data[:2], 0)

    def test_decode_at_offset(self):
        prefix = b"\x00" * 4
        data = prefix + encode_instruction(Instruction.of("return-void"), 0)
        decoded = parse_instruction(data, 4)
        self.assertEqual(decoded.name, "return-void")

    def test_by_name_and_value_agree(self):
        for opcode in ALL_OPCODES:
            self.assertIs(by_name(opcode.name), opcode)
            self.assertIs(by_value(opcode.value), opcode)

    def test_unknown_mnemonic(self):
        with self.assertRaises(KeyError):
            by_name("definitely-not-an-opcode")


class RegisterPackingTests(unittest.TestCase):
    def test_five_register_invoke(self):
        instruction = Instruction.invoke("invoke-virtual", [1, 2, 3, 4, 5], index=7)
        data = encode_instruction(instruction, 0)
        decoded = parse_instruction(data, 0)
        self.assertEqual(decoded.registers, (1, 2, 3, 4, 5))
        self.assertEqual(decoded.operands["A"], 5)
        self.assertEqual(decoded.operands["index"], 7)

    def test_three_register_invoke(self):
        instruction = Instruction.invoke("invoke-static", [3, 4, 5], index=9)
        decoded = parse_instruction(encode_instruction(instruction, 0), 0)
        self.assertEqual(decoded.registers, (3, 4, 5))

    def test_range_invoke_accepts_many_registers(self):
        registers = list(range(10, 30))
        instruction = Instruction.invoke("invoke-static/range", registers, index=4)
        decoded = parse_instruction(encode_instruction(instruction, 0), 0)
        self.assertEqual(decoded.registers, tuple(registers))
        self.assertEqual(decoded.operands["A"], len(registers))

    def test_range_invoke_requires_contiguous_registers(self):
        with self.assertRaises(InstructionError):
            Instruction.invoke("invoke-static/range", [1, 3], index=0)

    def test_invoke_polymorphic_keeps_proto_index(self):
        instruction = Instruction.invoke("invoke-polymorphic", [0, 1], index=3, index2=4)
        decoded = parse_instruction(encode_instruction(instruction, 0), 0)
        self.assertEqual(decoded.operands["index"], 3)
        self.assertEqual(decoded.operands["index2"], 4)

    def test_invoke_polymorphic_requires_proto(self):
        with self.assertRaises(InstructionError):
            Instruction.invoke("invoke-polymorphic", [0], index=3)

    def test_more_than_five_registers_needs_range_form(self):
        with self.assertRaises(InstructionError):
            Instruction.invoke("invoke-virtual", [0, 1, 2, 3, 4, 5], index=0)

    def test_register_out_of_range(self):
        with self.assertRaises(InstructionError):
            Instruction.invoke("invoke-virtual", [0x10000], index=0)


class LiteralTests(unittest.TestCase):
    def test_const_four_signed(self):
        for value in (-8, -1, 0, 1, 7):
            instruction = Instruction.of("const/4", A=0, lit=value)
            decoded = parse_instruction(encode_instruction(instruction, 0), 0)
            self.assertEqual(decoded.operands["lit"], value)

    def test_const_sixteen(self):
        for value in (-32768, -1, 0, 32767):
            instruction = Instruction.of("const/16", A=1, lit=value)
            decoded = parse_instruction(encode_instruction(instruction, 0), 0)
            self.assertEqual(decoded.operands["lit"], value)

    def test_const_wide_sixty_four(self):
        value = -0x1234567890
        instruction = Instruction.of("const-wide", A=2, lit=value)
        decoded = parse_instruction(encode_instruction(instruction, 0), 0)
        self.assertEqual(decoded.operands["lit"], value)

    def test_const_high16_is_shifted(self):
        instruction = Instruction.of("const/high16", A=0, lit=0x12340000)
        decoded = parse_instruction(encode_instruction(instruction, 0), 0)
        self.assertEqual(decoded.operands["lit"], 0x12340000)

    def test_literal_out_of_range(self):
        instruction = Instruction.of("const/4", A=0, lit=8)
        with self.assertRaises(InstructionError):
            encode_instruction(instruction, 0)


class BranchTests(unittest.TestCase):
    def test_branch_offsets_are_relative_to_the_instruction(self):
        method = MethodImplementation(1)
        method.instructions.extend(
            [
                Instruction.of("goto"),
                Instruction.of("nop"),
                Instruction.of("return-void"),
            ]
        )
        method.instructions[0].target_label = method.new_label(2)
        data = method.assemble()
        # goto at code unit 0 jumping to code unit 2: two code units forward
        self.assertEqual(data[0:2], b"\x28\x02")

    def test_conditional_branch_roundtrip(self):
        method = MethodImplementation(2)
        method.instructions.extend(
            [
                Instruction.of("if-eqz", A=0),
                Instruction.of("return-void"),
                Instruction.of("return-void"),
            ]
        )
        # if-eqz is 2 code units, so instruction 1 starts at address 2
        method.instructions[0].target_label = method.new_label(1)
        decoded = MethodImplementation.from_code_item(_code_item(method))
        self.assertEqual(decoded.instructions[0].target_label.position, 2)

    def test_goto_widening(self):
        from pydex.opcodes import by_name

        method = MethodImplementation(1)
        method.instructions.append(Instruction.of("goto"))
        for _ in range(40000):  # beyond the goto/16 reach of +-32767
            method.instructions.append(Instruction.of("nop"))
        method.instructions[0].target_label = method.new_label(40000)
        method.instructions.append(Instruction.of("return-void"))
        data = method.assemble()
        self.assertEqual(data[0], by_name("goto/32").value)
        decoded = MethodImplementation.from_code_item(_code_item(method))
        self.assertEqual(decoded.instructions[0].name, "goto/32")
        self.assertEqual(decoded.instructions[0].target_label.position, 40002)

    def test_goto_widens_only_as_far_as_needed(self):
        from pydex.opcodes import by_name

        method = MethodImplementation(1)
        method.instructions.append(Instruction.of("goto"))
        for _ in range(30000):  # fits in goto/16, so it must stay a 2 unit branch
            method.instructions.append(Instruction.of("nop"))
        method.instructions[0].target_label = method.new_label(30000)
        method.instructions.append(Instruction.of("return-void"))
        data = method.assemble()
        self.assertEqual(data[0], by_name("goto/16").value)
        self.assertEqual(method.instructions[0].instruction_code_units(), 2)

    def test_conditional_branch_out_of_range_is_reported(self):
        method = MethodImplementation(1)
        method.instructions.append(Instruction.of("if-eqz", A=0))
        for _ in range(40000):
            method.instructions.append(Instruction.of("nop"))
        method.instructions[0].target_label = method.new_label(40000)
        method.instructions.append(Instruction.of("return-void"))
        with self.assertRaises(InstructionError):
            method.assemble()


def _code_item(method: MethodImplementation):
    """Assemble a method into a parsed CodeItem for round-trip tests."""
    from pydex.code import CodeItem

    data = method.assemble_code_item()
    return CodeItem.from_bytes(data, 0)


class PayloadTests(unittest.TestCase):
    def test_packed_switch_payload(self):
        method = MethodImplementation(1)
        switch = Instruction.of("packed-switch", A=0)
        payload = PackedSwitchPayload(
            1, [method.new_label(3), method.new_label(4)]
        )
        method.instructions.extend(
            [switch, Instruction.of("nop"), payload,
             Instruction.of("return-void"), Instruction.of("return-void")]
        )
        switch.target_label = method.new_label(2)  # label on the payload
        method.assemble()
        # switch is 3 code units, then the nop, so the payload sits at 4 and the
        # two return-void instructions land at 12 and 13
        decoded = MethodImplementation.from_code_item(_code_item(method))
        payloads = [instruction for instruction in decoded.instructions if instruction.is_payload]
        self.assertEqual(len(payloads), 1)
        self.assertEqual(payloads[0].name, "packed-switch-payload")
        self.assertEqual([target.position for target in payloads[0].targets], [12, 13])

    def test_sparse_switch_payload(self):
        method = MethodImplementation(1)
        switch = Instruction.of("sparse-switch", A=0)
        payload = SparseSwitchPayload(
            [(10, method.new_label(3)), (20, method.new_label(4))]
        )
        method.instructions.extend(
            [switch, Instruction.of("nop"), payload,
             Instruction.of("return-void"), Instruction.of("return-void")]
        )
        switch.target_label = method.new_label(2)
        method.assemble()
        decoded = MethodImplementation.from_code_item(_code_item(method))
        payloads = [instruction for instruction in decoded.instructions if instruction.is_payload]
        self.assertEqual(payloads[0].entries[0][0], 10)
        # a sparse payload is 2 + 4 * count code units, so the returns land at 14/15
        self.assertEqual([target.position for target in payloads[0].targets], [14, 15])

    def test_array_payload(self):
        method = MethodImplementation(1)
        filler = Instruction.of("fill-array-data", A=0)
        payload = ArrayPayload(4, [1, -2, 3, -4])
        method.instructions.extend(
            [filler, Instruction.of("nop"), payload, Instruction.of("return-void")]
        )
        filler.target_label = method.new_label(2)
        method.assemble()
        decoded = MethodImplementation.from_code_item(_code_item(method))
        payloads = [instruction for instruction in decoded.instructions if instruction.is_payload]
        self.assertEqual(payloads[0].element_width, 4)
        self.assertEqual(list(payloads[0].elements), [1, -2, 3, -4])

    def test_payload_is_padded_to_an_even_address(self):
        method = MethodImplementation(1)
        filler = Instruction.of("fill-array-data", A=0)
        payload = ArrayPayload(2, [1, 2])
        # a payload placed at an odd code address must gain a nop pad in front
        method.instructions.extend(
            [filler, Instruction.of("nop"), Instruction.of("nop"), payload,
             Instruction.of("return-void")]
        )
        filler.target_label = method.new_label(3)
        method.assemble()
        self.assertEqual(payload.address % 2, 0)
        self.assertEqual(payload.address, 6)
        # the pad nop is now instruction 3 and the payload moved to index 4
        self.assertEqual(method.instructions[3].name, "nop")
        self.assertIs(method.instructions[4], payload)


class MethodAssemblyTests(unittest.TestCase):
    def test_insert_and_remove_keep_labels(self):
        method = MethodImplementation(1)
        method.instructions.extend(
            [Instruction.of("nop"), Instruction.of("nop"), Instruction.of("return-void")]
        )
        label = method.new_label(2)
        method.insert(1, Instruction.of("nop"), Instruction.of("nop"))
        self.assertEqual(label.index, 4)
        method.remove(1, 2)
        self.assertEqual(label.index, 2)

    def test_nop_out_keeps_size_and_labels(self):
        method = MethodImplementation(1)
        method.instructions.extend(
            [
                Instruction.of("const/16", A=0, lit=1),
                Instruction.of("return-void"),
                Instruction.of("nop"),
            ]
        )
        tail = method.new_label(2)
        method.nop_out(0)
        self.assertEqual(len(method.instructions), 4)  # const/16 -> two nops
        self.assertTrue(all(instruction.name == "nop" for instruction in method.instructions[:2]))
        self.assertEqual(tail.index, 3)

    def test_nop_out_moves_labels_inside_the_range(self):
        method = MethodImplementation(1)
        method.instructions.extend(
            [Instruction.of("const/16", A=0, lit=1), Instruction.of("return-void")]
        )
        inside = method.new_label(0)
        method.nop_out(0)
        self.assertEqual(inside.index, 0)
        self.assertEqual(method.address_of_index(inside.index), 0)

    def test_nop_out_rejects_payloads(self):
        method = MethodImplementation(1)
        method.instructions.append(ArrayPayload(1, [0, 0]))
        with self.assertRaises(InstructionError):
            method.nop_out(0)

    def test_outs_size_counts_invoke_registers(self):
        from pydex.code import compute_outs_size

        method = MethodImplementation(10)
        method.instructions.append(Instruction.invoke("invoke-static/range", list(range(4, 9)), index=0))
        self.assertEqual(compute_outs_size(method.instructions), 5)

    def test_replace_rejects_size_change(self):
        method = MethodImplementation(1)
        method.instructions.extend([Instruction.of("const/16", A=0, lit=1), Instruction.of("return-void")])
        with self.assertRaises(InstructionError):
            method.replace(0, Instruction.of("const/4", A=0, lit=1))


if __name__ == "__main__":
    unittest.main()
