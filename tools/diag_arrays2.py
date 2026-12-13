"""Diagnostic: byte level trace of encoded_array parsing."""
import sys

sys.path.insert(0, "/workspace")

from pydex.dexfile import DexFile
from pydex.values import parse_encoded_value

d = DexFile.from_file("/workspace/work/apk/classes.dex")
start = 0x13182a
size = d.buffer.u1(start)
print("size byte at 0x%x = %d (0x%02x)" % (start, size, size))
print("bytes:", bytes(d.buffer.data[start:start + 60]).hex())
pos = start + 1
for i in range(size):
    value, npos = parse_encoded_value(d.buffer, pos, d, len(d.buffer))
    print("%2d: 0x%04x hdr=0x%02x %-10r -> next 0x%x" % (i, pos, d.buffer.u1(pos), value, npos))
    pos = npos
print("end 0x%x ; next array size byte there = %d" % (pos, d.buffer.u1(pos)))
