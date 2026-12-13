"""Compare two dumps (dexlib2 reference vs PyDex) per method, not per line.

Parses ``METHOD``/``INSN``/``TRY``/``DEBUG`` records into a mapping keyed by
``(class, name, params, return, flags, registers)`` and diffs the bodies.  That
separates real semantic differences from ordering or formatting noise (a single
missing debug item shifts every following line in a plain ``diff``).

Usage: python3 tools/compare_methods.py <reference-dump> <py-dump> [limit]
"""
import collections
import sys


def parse(path):
    """Return an ordered {method_key: [body lines]} mapping."""
    methods = collections.OrderedDict()
    current = None
    with open(path, encoding="utf-8", errors="replace") as handle:
        for raw in handle:
            line = raw.rstrip("\n")
            kind = line.split("\t")[0]
            if kind == "METHOD":
                current = tuple(line.split("\t")[1:])
                methods[current] = []
            elif kind in ("INSN", "TRY", "DEBUG"):
                if current is not None:
                    methods[current].append(line)
            else:
                current = None
    return methods


def main():
    reference = parse(sys.argv[1])
    candidate = parse(sys.argv[2])
    limit = int(sys.argv[3]) if len(sys.argv) > 3 else 5

    missing = [key for key in reference if key not in candidate]
    extra = [key for key in candidate if key not in reference]
    differing = []
    deltas = collections.Counter()
    for key, body in reference.items():
        other = candidate.get(key)
        if other is None:
            continue
        if other == body:
            continue
        differing.append(key)
        ref_counter = collections.Counter(line.split("\t")[0] for line in body)
        py_counter = collections.Counter(line.split("\t")[0] for line in other)
        for kind in set(ref_counter) | set(py_counter):
            deltas[kind] += abs(ref_counter[kind] - py_counter[kind])

    print("methods: reference=%d candidate=%d" % (len(reference), len(candidate)))
    print("missing in candidate: %d" % len(missing))
    print("extra in candidate  : %d" % len(extra))
    print("bodies differing    : %d" % len(differing))
    print("record delta by kind: %s" % dict(deltas))

    for key in missing[:limit]:
        print("  MISSING %s" % (key,))
    for key in extra[:limit]:
        print("  EXTRA   %s" % (key,))

    for key in differing[:limit]:
        print("\n=== %s->%s%s%s flags=%s regs=%s" % key)
        left = reference[key]
        right = candidate.get(key, [])
        print("    ref records=%d py records=%d" % (len(left), len(right)))
        shown = 0
        for index in range(max(len(left), len(right))):
            a = left[index] if index < len(left) else "<none>"
            b = right[index] if index < len(right) else "<none>"
            if a == b:
                continue
            print("    ref: %s" % a)
            print("    py : %s" % b)
            shown += 1
            if shown >= 6:
                break
    return 1 if (missing or extra or differing) else 0


if __name__ == "__main__":
    raise SystemExit(main())
