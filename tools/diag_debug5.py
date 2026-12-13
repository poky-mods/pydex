"""Diagnostic: dump debug item sequences around the first difference."""
import sys

sys.path.insert(0, "/workspace")

from pydex.debug import encode_debug_info, parse_debug_info
from pydex.dexfile import DexFile

d = DexFile.from_file("/workspace/work/apk/classes.dex")
target = "Landroidx/fragment/app/FragmentContainerView;-><init>(Landroid/content/Context;Landroid/util/AttributeSet;Ll/ʹܿۤ֡;)V"
for cd, m in d.all_methods():
    if not m.has_code or m.ref.descriptor != target:
        continue
    ci = m.code_item()
    info = m.debug_info()
    encoded = encode_debug_info(info, lambda s: d.strings.index_of(s), lambda t: d.types.index_of(t))
    new, _ = parse_debug_info(encoded, 0, lambda i: d.strings.get(i), lambda i: d.types.get(i))
    print("orig items", len(info.items), "new", len(new.items))
    for i in range(len(info.items)):
        a = info.items[i]
        b = new.items[i] if i < len(new.items) else None
        if repr(a) != repr(b):
            for j in range(max(0, i - 3), min(len(info.items), i + 6)):
                print("%3d orig %-60s | new %s" % (j, repr(info.items[j]), repr(new.items[j]) if j < len(new.items) else "-"))
            break
