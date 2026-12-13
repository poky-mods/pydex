"""Per-module timing for the test suite, so slow modules are obvious."""
import os
import subprocess
import sys
import time

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "tests")
HERE = os.path.abspath(HERE)
modules = sorted(
    name[:-3]
    for name in os.listdir(HERE)
    if name.startswith("test_") and name.endswith(".py")
)

total = 0.0
rows = []
for module in modules:
    start = time.time()
    completed = subprocess.run(
        [sys.executable, "-m", "unittest", module],
        cwd=HERE,
        capture_output=True,
        text=True,
    )
    elapsed = time.time() - start
    total += elapsed
    tail = [line for line in completed.stderr.splitlines() if line.startswith("Ran ")]
    rows.append((elapsed, module, completed.returncode, tail[0] if tail else "?"))

rows.sort(reverse=True)
print("%8s  %-28s %s" % ("seconds", "module", "result"))
for elapsed, module, code, summary in rows:
    print("%8.1f  %-28s %s (%s)" % (elapsed, module, "ok" if code == 0 else "FAIL", summary))
print("%8.1f  total" % total)
