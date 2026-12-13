"""Measure debug_info re-encoding fidelity over every method with debug info."""
import sys

sys.path.insert(0, "/workspace")

from pydex.debug import encode_debug_info, parse_debug_info
from pydex.dexfile import DexFile

dex = DexFile.from_file("/workspace/work/apk/classes.dex")
data = dex.data
index_of_string = dex.strings.index_of
index_of_type = dex.types.index_of
resolve_string = dex.strings.get
resolve_type = dex.types.get

checked = identical = semantic = failed = 0
samples = []
for cls in dex.classes:
    for method in cls.methods:
        code_item = method.code_item()
        if code_item is None or not code_item.debug_info_off:
            continue
        info, end = parse_debug_info(
            data, code_item.debug_info_off, resolve_string, resolve_type
        )
        raw = bytes(data[code_item.debug_info_off:end])
        checked += 1
        try:
            encoded = encode_debug_info(info, index_of_string, index_of_type)
        except Exception as error:  # noqa: BLE001 - diagnostic
            failed += 1
            if len(samples) < 5:
                samples.append(("ERROR", method, repr(error)))
            continue
        if encoded == raw:
            identical += 1
            continue
        again, _ = parse_debug_info(encoded, 0, resolve_string, resolve_type)
        left = [(type(i).__name__, i.address, getattr(i, "line", None)) for i in info.items]
        right = [(type(i).__name__, i.address, getattr(i, "line", None)) for i in again.items]
        if left == right:
            semantic += 1
            if len(samples) < 5:
                samples.append(("BYTES", method, (raw.hex(), encoded.hex())))
        elif len(samples) < 8:
            for a, b in zip(left, right):
                if a != b:
                    samples.append(("FIRST-DIFF", method, (a, b)))
                    break
            else:
                samples.append(("LEN", method, (len(left), len(right))))

print(
    "checked=%d identical=%d semantic_only=%d failed=%d"
    % (checked, identical, semantic, failed)
)
for kind, method, detail in samples:
    print(" ", kind, method, detail)
