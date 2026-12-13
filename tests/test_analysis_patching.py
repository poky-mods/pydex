"""Tests for pydex.analysis and pydex.patching."""
import unittest

from support import build_sample_dex, corpus_dex_bytes

import pydex
from pydex.analysis import (
    CallGraph,
    analyze_method,
    build_call_graph,
    dex_statistics,
    iter_instruction_uses,
    registers_used,
)
from pydex.patching import (
    assemble_smali_like,
    disassemble_to_text,
    insert_instructions,
    new_method,
    patch_opcode,
)
from pydex.instruction import PackedSwitchPayload


class InstructionUseTests(unittest.TestCase):
    def setUp(self):
        self.dex = pydex.DexFile.from_bytes(build_sample_dex())
        self.method = self.dex.get_class("Lcom/example/Probe;").find_method("answer")

    def test_uses_are_in_order(self):
        uses = list(iter_instruction_uses(self.method.implementation()))
        self.assertTrue(uses)
        self.assertEqual([use.index for use in uses], sorted(use.index for use in uses))

    def test_const_writes_register_zero(self):
        first = next(iter(iter_instruction_uses(self.method.implementation())))
        self.assertEqual(first.instruction.name, "const/16")
        self.assertEqual(first.registers_written, (0,))
        self.assertEqual(first.registers_read, ())

    def test_return_reads_register_zero(self):
        uses = list(iter_instruction_uses(self.method.implementation()))
        last = uses[-1]
        self.assertEqual(last.instruction.name, "return")
        self.assertEqual(last.registers_read, (0,))

    def test_registers_used(self):
        self.assertEqual(registers_used(self.method.implementation()), 1)


class MethodAnalysisTests(unittest.TestCase):
    def setUp(self):
        self.dex = pydex.DexFile.from_bytes(build_sample_dex())
        self.method = self.dex.get_class("Lcom/example/Probe;").find_method("answer")

    def test_basic_metrics(self):
        analysis = analyze_method(self.method, self.dex)
        self.assertEqual(analysis.register_count, 1)
        self.assertEqual(analysis.instruction_count, 2)
        self.assertEqual(analysis.bytecode_size, 6)
        self.assertFalse(analysis.has_switch)
        self.assertEqual(analysis.try_blocks, 0)

    def test_cfg(self):
        analysis = analyze_method(self.method, self.dex)
        cfg = analysis.cfg
        self.assertIsNotNone(cfg)
        self.assertEqual(len(cfg), 1)
        block = cfg.block_at(0)
        self.assertIsNotNone(block)
        self.assertEqual(block.start, 0)

    def test_as_dict(self):
        payload = analyze_method(self.method, self.dex).as_dict()
        self.assertEqual(payload["instructions"], 2)
        self.assertIn("basic_blocks", payload)


class CorpusAnalysisTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dex = pydex.DexFile.from_bytes(corpus_dex_bytes())

    def test_statistics(self):
        stats = dex_statistics(self.dex)
        self.assertEqual(stats["classes"], 1129)
        self.assertEqual(stats["methods"], 7327)
        self.assertEqual(stats["instructions"], 170105)

    def test_call_graph(self):
        graph = build_call_graph(self.dex, include_external=False)
        self.assertIsInstance(graph, CallGraph)
        self.assertGreater(len(graph), 500)
        self.assertTrue(graph.roots)

    def test_graph_edges_are_consistent(self):
        graph = build_call_graph(self.dex, include_external=False)
        for caller in list(graph.edges)[:200]:
            for callee in graph.callees_of(caller):
                self.assertIn(caller, graph.callers_of(callee))

    def test_reachable_from(self):
        graph = build_call_graph(self.dex, include_external=True)
        roots = graph.roots[:3]
        reachable = graph.reachable_from(roots)
        self.assertTrue(set(roots) <= reachable)

    def test_analyze_largest_method(self):
        largest = None
        for class_def in self.dex.classes:
            for method in class_def.methods:
                implementation = method.implementation()
                if implementation is None:
                    continue
                size = len(implementation.instructions)
                if largest is None or size > largest[0]:
                    largest = (size, method)
        self.assertIsNotNone(largest)
        analysis = analyze_method(largest[1], self.dex)
        self.assertEqual(analysis.instruction_count, largest[0])
        self.assertGreater(analysis.register_count, 0)


class PatchingTests(unittest.TestCase):
    def setUp(self):
        self.dex = pydex.DexFile.from_bytes(build_sample_dex())
        self.implementation = (
            self.dex.get_class("Lcom/example/Probe;").find_method("answer").implementation()
        )

    def test_patch_opcode_same_size(self):
        # const/16 -> const/16 with a new literal keeps the encoded size
        patched = patch_opcode(self.implementation, 0, "const/16", A=0, lit=7)
        self.assertEqual(patched.name, "const/16")
        self.assertEqual(patched.operands["lit"], 7)

    def test_patch_opcode_rejects_size_change(self):
        with self.assertRaises(pydex.InstructionError):
            patch_opcode(self.implementation, 0, "const/4", A=0, lit=1)

    def test_patch_opcode_rejects_payloads(self):
        self.implementation.instructions.append(PackedSwitchPayload(0, []))
        with self.assertRaises(pydex.InstructionError):
            patch_opcode(self.implementation, len(self.implementation.instructions) - 1, "nop")

    def test_insert_instructions(self):
        insert_instructions(self.implementation, 0, [pydex.Instruction.of("nop")])
        self.assertEqual(self.implementation.instructions[0].name, "nop")
        self.assertEqual(self.implementation.instructions[1].name, "const/16")

    def test_assemble_smali_like(self):
        body = assemble_smali_like(
            ["const/4 v0, 0x1", "return v0"], dex=self.dex
        )
        self.assertEqual(len(body.instructions), 2)
        self.assertEqual(body.register_count, 1)
        self.assertEqual(body.instructions[0].operands["lit"], 1)

    def test_assemble_rejects_unknown_mnemonic(self):
        with self.assertRaises(pydex.InstructionError):
            assemble_smali_like(["frobnicate v0"], dex=self.dex)

    def test_disassemble(self):
        method = self.dex.get_class("Lcom/example/Probe;").find_method("answer")
        text = disassemble_to_text(method, self.dex)
        self.assertIn("const/16", text)
        self.assertIn("return", text)

    def test_new_method(self):
        builder = pydex.DexBuilder.from_dexfile(self.dex)
        body = assemble_smali_like(["const/4 v0, 0x1", "return v0"])
        method = new_method(builder, "Lcom/example/Probe;", "flag", "I", (), body.instructions)
        self.assertEqual(method.name, "flag")
        rebuilt = pydex.DexFile.from_bytes(builder.to_bytes())
        found = rebuilt.get_class("Lcom/example/Probe;").find_method("flag")
        self.assertIsNotNone(found)
        self.assertEqual(found.implementation().instructions[0].operands["lit"], 1)


class CorpusPatchingTests(unittest.TestCase):
    def test_patch_in_large_method_and_rebuild(self):
        dex = pydex.DexFile.from_bytes(corpus_dex_bytes())
        target = None
        for class_def in dex.classes:
            for method in class_def.methods:
                implementation = method.implementation()
                if implementation is None:
                    continue
                for index, instruction in enumerate(implementation.instructions):
                    if instruction.name == "const/16":
                        target = (method, implementation, index)
                        break
                if target:
                    break
            if target:
                break
        self.assertIsNotNone(target, "no const/16 in the corpus")
        method, implementation, index = target
        original = implementation.instructions[index].operands["lit"]
        patch_opcode(implementation, index, "const/16", lit=original ^ 0x1)
        rebuilt = pydex.DexFile.from_bytes(dex.to_bytes(preserve_layout=False))
        self.assertEqual(rebuilt.verify(), [])
        patched = rebuilt.get_class(method.class_type).find_method(
            method.name, method.parameters, method.return_type
        )
        self.assertIsNotNone(patched)
        self.assertEqual(
            patched.implementation().instructions[index].operands["lit"], original ^ 0x1
        )


if __name__ == "__main__":
    unittest.main()
