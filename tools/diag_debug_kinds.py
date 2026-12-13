import sys

sys.path.insert(0, "/workspace")

import collections

import pydex

dex = pydex.DexFile.from_file("/workspace/work/apk/classes.dex")
counts = collections.Counter()
for class_def in dex.classes:
    for method in class_def.methods:
        if method.code_item() is None:
            continue
        implementation = method.implementation()
        if not implementation.debug_info:
            continue
        last = implementation.instructions[-1].address if implementation.instructions else -1
        for item in implementation.debug_info.visible_items(last):
            counts[type(item).__name__] += 1
print(dict(counts))
