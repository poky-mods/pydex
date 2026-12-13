"""Diagnostic: semantic comparison of debug info before/after re-encoding."""
import sys

sys.path.insert(0, "/workspace")

from pydex.debug import encode_debug_info, parse_debug_info
from pydex.dexfile import DexFile

d = DexFile.from_file("/workspace/work/apk/classes.dex")
bad = 0
checked = 0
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
    checked += 1
    re_info, _ = parse_debug_info(encoded, 0, lambda i: d.strings.get(i), lambda i: d.types.get(i))
    def sig(x):
        return [(type(it).__name__, it.address, getattr(it, "line", None), getattr(it, "register", None),
                 getattr(it, "name", None), getattr(it, "type", None)) for it in x.items]
    if sig(info) != sig(re_info) or info.line_start != re_info.line_start or info.parameter_names != re_info.parameter_names:
        bad += 1
        if bad <= 2:
            print("SEMANTIC DIFF", m.ref.descriptor)
            print("  orig:", sig(info)[:8])
            print("  new :", sig(re_info)[:8])
print("re-encoded debug infos: %d, semantic differences: %d" % (checked, bad))
