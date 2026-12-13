"""Compare the PyDex dump against the dexlib2 reference dump.

Reports line counts, the first differing lines and a summary by record kind so
discrepancies can be triaged by category (CLASS / FIELD / METHOD / INSN / TRY /
DEBUG) instead of eyeballing a 480k line diff.
"""
import collections
import sys


def load(path):
    with open(path, encoding="utf-8", errors="replace") as handle:
        return [line.rstrip("\n") for line in handle]


def main():
    reference = load(sys.argv[1])
    candidate = load(sys.argv[2])
    print("reference lines: %d" % len(reference))
    print("candidate lines: %d" % len(candidate))

    ref_counts = collections.Counter(line.split("\t")[0] for line in reference)
    cand_counts = collections.Counter(line.split("\t")[0] for line in candidate)
    print("\nrecord kind counts (reference vs candidate):")
    for kind in sorted(set(ref_counts) | set(cand_counts)):
        flag = "" if ref_counts[kind] == cand_counts[kind] else "   <-- DIFF"
        print("  %-10s %8d %8d%s" % (kind, ref_counts[kind], cand_counts[kind], flag))

    if reference == candidate:
        print("\nIDENTICAL")
        return 0

    limit = int(sys.argv[3]) if len(sys.argv) > 3 else 15
    shown = 0
    differences_by_kind = collections.Counter()
    for index, (left, right) in enumerate(zip(reference, candidate)):
        if left == right:
            continue
        differences_by_kind[left.split("\t")[0]] += 1
        if shown < limit:
            print("\nline %d" % (index + 1))
            print("  ref: %s" % left)
            print("  py : %s" % right)
            shown += 1
    extra = abs(len(reference) - len(candidate))
    if extra:
        print("\n%d extra/missing lines" % extra)
    print("\ndifferences by kind: %s" % dict(differences_by_kind))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
