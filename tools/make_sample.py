import sys

sys.path.insert(0, "/workspace")
sys.path.insert(0, "/workspace/tests")

import support

open("/tmp/sample.dex", "wb").write(support.build_sample_dex())
print("written")
