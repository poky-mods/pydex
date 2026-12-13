"""Rebuild the real-world DEX canonically and validate the result."""
import sys
import time

sys.path.insert(0, "/workspace")

from pydex.builder import DexBuilder
from pydex.dexfile import DexFile
from pydex.writer import DexWriter

source = "/workspace/work/apk/classes.dex"
d = DexFile.from_file(source)
b = DexBuilder.from_dexfile(d)
start = time.time()
out = DexWriter.from_builder(b).write()
print("rebuilt %d bytes in %.2fs" % (len(out), time.time() - start))
open("/tmp/rebuilt.dex", "wb").write(out)

d2 = DexFile(out, "rebuilt")
print(d2.summary())
issues = d2.verify(deep=True)
print("verify issues:", issues[:6] if issues else "NONE")

# semantic comparison: every class/method/field must survive
orig_classes = {c.class_type for c in d.classes}
new_classes = {c.class_type for c in d2.classes}
print("classes equal:", orig_classes == new_classes, len(orig_classes), len(new_classes))

missing = 0
mismatch = 0
for cd, m in d.all_methods():
    found = d2.find_method(m.ref.descriptor)
    if not found:
        missing += 1
        continue
    if m.has_code:
        impl1 = m.implementation()
        impl2 = found[1].implementation()
        if impl2 is None or impl1.assemble() != impl2.assemble():
            mismatch += 1
print("methods missing:", missing, "bytecode mismatches:", mismatch)
