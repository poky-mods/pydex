"""Diagnostic: inspect map_list layout and item walk boundaries."""
import sys

sys.path.insert(0, "/workspace")

from pydex.dexfile import DexFile

d = DexFile.from_file("/workspace/work/apk/classes.dex")
print("data_off=0x%x data_size=0x%x" % (d.header.data_off, d.header.data_size))
for item in sorted(d.map_items, key=lambda i: i.offset):
    print("0x%04x %-30s size=%-6d off=0x%x" % (item.type, item.name, item.size, item.offset))

print()
for item_type, off, length in d.iter_data_items():
    if 0x131000 <= off <= 0x131900:
        print("item 0x%04x at 0x%x len %d" % (item_type, off, length))
