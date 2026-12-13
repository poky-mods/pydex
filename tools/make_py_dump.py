"""Generate the PyDex dump in the reference (RefDump.java) format.

Usage: python3 tools/make_py_dump.py <dex> <output> [--full]
"""
import sys

sys.path.insert(0, "/workspace")

from pydex.dexdump import dump_dex
from pydex.dexfile import DexFile

source, destination = sys.argv[1], sys.argv[2]
full = "--full" in sys.argv
dex = DexFile.from_file(source)
with open(destination, "w", encoding="utf-8") as handle:
    dump_dex(dex, handle, full=full)
print("wrote %s" % destination)
