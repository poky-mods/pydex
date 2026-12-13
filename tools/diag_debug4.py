"""Diagnostic: check for duplicate (address, line) debug items."""
import sys
from collections import Counter

sys.path.insert(0, "/workspace")

from pydex.debug import LineNumber
from pydex.dexfile import DexFile

d = DexFile.from_file("/workspace/work/apk/classes.dex")
dups = 0
examples = []
for cd, m in d.all_methods():
    if not m.has_code:
        continue
    info = m.debug_info()
    if not info:
        continue
    keys = Counter((it.address, it.line) for it in info.items if isinstance(it, LineNumber))
    repeated = [(k, v) for k, v in keys.items() if v > 1]
    if repeated:
        dups += 1
        if len(examples) < 3:
            examples.append((m.ref.descriptor, repeated[:3]))
print("methods with duplicate (address,line) line items:", dups)
for e in examples:
    print("  ", e)
