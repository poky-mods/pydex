"""Diagnostic: locate the first differing debug item."""
import sys

sys.path.insert(0, "/workspace")

from pydex.debug import encode_debug_info, parse_debug_info
from pydex.dexfile import DexFile

d = DexFile.from_file("/workspace/work/apk/classes.dex")
shown = 0
for cd, m in d.all_methods():
    if not m.has_code:
        continue
    ci = m.code_item()
    if not ci.debug_info_off:
        continue
    info = m.debug_info()
    encoded = encode_debug_info(info, lambda s: d.strings.index_of(s), lambda t: d.types.index_of(t))
    original = bytes(d.buffer.data[ci.debug_info_off:ci.debug_info_off + len(encoded)])
    if encoded == original:
        continue
    new, _ = parse_debug_info(encoded, 0, lambda i: d.strings.get(i), lambda i: d.types.get(i))
    for i, (a, b) in enumerate(zip(info.items, new.items)):
        if repr(a) != repr(b):
            print(m.ref.descriptor, "item", i, "of", len(info.items), "->", len(new.items))
            print("   orig:", a)
            print("   new :", b)
            shown += 1
            break
    if shown >= 4:
        break
