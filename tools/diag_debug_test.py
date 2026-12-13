"""Reproduce the test_values_debug corpus comparison and explain mismatches."""
import sys

sys.path.insert(0, "/workspace")

from pydex.debug import parse_debug_info
from pydex.dexfile import DexFile

dex = DexFile.from_file("/workspace/work/apk/classes.dex")
checked = identical = 0
shown = 0
for class_def in dex.classes:
    for method in class_def.methods:
        implementation = method.implementation()
        if implementation is None or implementation.debug_info is None:
            continue
        code_item = method.code_item()
        original = bytes(
            dex.buffer.data[code_item.debug_info_off:code_item.debug_info_off + 512]
        )
        encoded = implementation.debug_info.to_bytes(
            dex.strings.index_of, dex.types.index_of, implementation.code_units
        )
        checked += 1
        if original[: len(encoded)] == encoded:
            identical += 1
        elif shown < 5:
            shown += 1
            info = implementation.debug_info
            raw_end = parse_debug_info(
                dex.buffer.data,
                code_item.debug_info_off,
                dex.strings.get,
                dex.types.get,
            )[1]
            raw_len = raw_end - code_item.debug_info_off
            print(
                "MISMATCH %s\n  raw_len=%d enc_len=%d items=%d code_units=%d"
                % (method.ref.descriptor, raw_len, len(encoded), len(info.items),
                   implementation.code_units)
            )
            print("  raw:", original[:raw_len].hex())
            print("  enc:", encoded.hex())
print("checked=%d identical=%d" % (checked, identical))
