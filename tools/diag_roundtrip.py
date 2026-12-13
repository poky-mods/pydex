"""Diagnostic: find instructions that do not re-encode byte identically."""
import sys

sys.path.insert(0, "/workspace")
from collections import Counter

from pydex.dexfile import DexFile
from pydex.instruction import parse_instruction

d = DexFile.from_file("/workspace/work/apk/classes.dex")
diffs = Counter()
examples = {}
for cd, m in d.all_methods():
    if not m.has_code:
        continue
    impl = m.implementation()
    orig = m.code_item().insns
    try:
        enc = impl.assemble()
    except Exception as e:  # noqa: BLE001
        diffs["EXC:" + str(e)[:50]] += 1
        continue
    if enc == orig:
        continue
    off = 0
    while off < len(orig):
        i1 = parse_instruction(orig, off)
        i2 = parse_instruction(enc, off)
        if i1.raw != i2.raw:
            key = (i1.name, i1.format.name)
            diffs[key] += 1
            examples.setdefault(
                key,
                (m.ref.descriptor, off, i1.operands, i2.operands, i1.raw.hex(), i2.raw.hex(),
                 getattr(i1.target_label, "position", None)),
            )
        off += i1.instruction_code_units() * 2
for k, v in diffs.most_common(15):
    print(v, k)
    if k in examples:
        print("   ", examples[k])
