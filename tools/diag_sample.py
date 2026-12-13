import sys

sys.path.insert(0, "/workspace")
sys.path.insert(0, "/workspace/tests")

import pydex
import support

dex = pydex.DexFile.from_bytes(support.build_sample_dex())
for cls in dex.classes:
    print(cls.class_type)
    print("  methods:", [(m.name, m.parameters, m.return_type) for m in cls.methods])
    print("  fields :", [(f.name, f.type) for f in cls.fields])
