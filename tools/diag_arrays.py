"""Diagnostic: walk the encoded_array_item section manually."""
import sys

sys.path.insert(0, "/workspace")

from pydex.dexfile import DexFile
from pydex.values import parse_encoded_array

d = DexFile.from_file("/workspace/work/apk/classes.dex")
off = 0x131827
for i in range(8):
    try:
        values, end = parse_encoded_array(d.buffer, off, d, len(d.buffer))
        print("array %d at 0x%x len=%d values=%d %r" % (i, off, end - off, len(values), values[:3]))
        off = end
    except Exception as exc:  # noqa: BLE001
        print("array %d at 0x%x FAILED: %s" % (i, off, exc))
        print("bytes:", bytes(d.buffer.data[off:off + 32]).hex())
        break
