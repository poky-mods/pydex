"""Diagnostic: trace the debug info encoder for one method."""
import sys

sys.path.insert(0, "/workspace")

from pydex.debug import DebugItem, LineNumber, encode_debug_info, parse_debug_info, _item_order
from pydex.dexfile import DexFile

d = DexFile.from_file("/workspace/work/apk/classes.dex")
target = "Landroidx/fragment/app/FragmentContainerView;-><init>(Landroid/content/Context;Landroid/util/AttributeSet;Ll/ʹܿۤ֡;)V"
for cd, m in d.all_methods():
    if not m.has_code or m.ref.descriptor != target:
        continue
    info = m.debug_info()
    items = sorted(info.items, key=lambda it: (it.address, _item_order(it)))
    print("sorted items 10..22:")
    for j in range(10, 23):
        print("  %3d %s" % (j, repr(items[j])))
    print("line_start", info.line_start, "params", info.parameter_names)
    encoded = encode_debug_info(info, lambda s: d.strings.index_of(s), lambda t: d.types.index_of(t))
    new, _ = parse_debug_info(encoded, 0, lambda i: d.strings.get(i), lambda i: d.types.get(i))
    print("new 10..22:")
    for j in range(10, 23):
        print("  %3d %s" % (j, repr(new.items[j]) if j < len(new.items) else "-"))
