"""Diagnostic: validate debug info round-trip and data item scanning."""
import sys

sys.path.insert(0, "/workspace")

from pydex.dexfile import DexFile
from pydex.debug import encode_debug_info

d = DexFile.from_file("/workspace/work/apk/classes.dex")

# 1. debug info: parse + re-encode
same = differ = 0
first = None
for cd, m in d.all_methods():
    if not m.has_code:
        continue
    ci = m.code_item()
    if not ci.debug_info_off:
        continue
    info = m.debug_info()
    raw_start = ci.debug_info_off
    encoded = encode_debug_info(
        info, lambda s: d.strings.index_of(s), lambda t: d.types.index_of(t)
    )
    original = bytes(d.buffer.data[raw_start:raw_start + len(encoded)])
    if encoded == original:
        same += 1
    else:
        differ += 1
        if first is None:
            first = (m.ref.descriptor, len(original), len(encoded))
print("debug info identical: %d, different: %d" % (same, differ))
if first:
    print("  first diff:", first)

# 2. data item scan covers the data section
start = d.header.data_off
end = start
prev_end = start
gaps = 0
for item_type, off, length in d.iter_data_items():
    if off > prev_end:
        gaps += 1
    prev_end = max(prev_end, off + length)
    end = max(end, off + length)
print("data section 0x%x..0x%x, scanned end 0x%x, file 0x%x, gaps %d"
      % (start, start + d.header.data_size, end, len(d.data), gaps))
print("uncovered tail bytes:", len(d.data) - end)
