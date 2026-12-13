"""Profile the canonical rebuild to find hot spots."""
import cProfile
import pstats
import sys

sys.path.insert(0, "/workspace")

from pydex.builder import DexBuilder
from pydex.dexfile import DexFile
from pydex.writer import DexWriter

d = DexFile.from_file("/workspace/work/apk/classes.dex")
builder = DexBuilder.from_dexfile(d)
profiler = cProfile.Profile()
profiler.enable()
DexWriter.from_builder(builder).write()
profiler.disable()
stats = pstats.Stats(profiler)
stats.sort_stats("cumulative").print_stats(25)
