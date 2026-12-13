"""Command line toolkit: ``python -m pydex <command> ...``

Commands (all pure standard library, mirroring what baksmali/dexdump/apktool
offer for the same jobs)::

    info       header/pool/class summary of a DEX or APK
    verify     integrity checks (checksum, signature, offsets, bytecode)
    stats      instruction/register/call statistics
    list       classes, methods or fields (filterable)
    dump       disassemble one method to text
    dex        extract DEX files from an APK
    apk        APK summary (entries, dex files, sizes)
    rebuild    rewrite a DEX (layout preserving or canonical)
    diff       compare two DEX files structurally
    strings    list strings present in the pool only
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional

from . import __version__


def _open(path: str):
    """Open a DEX or APK transparently."""
    from .apk import ApkFile, is_dex_name
    from .dexfile import DexFile

    lower = path.lower()
    if lower.endswith(".apk") or lower.endswith(".zip") or lower.endswith(".jar"):
        return ApkFile.from_file(path)
    with open(path, "rb") as handle:
        head = handle.read(4)
    if head == b"dex\n":
        return DexFile.from_file(path)
    return ApkFile.from_file(path)


def _dex_list(target) -> List[Any]:
    from .apk import ApkFile
    from .container import DexContainer, is_dex_container
    from .dexfile import DexFile

    if isinstance(target, ApkFile):
        return target.dex_files
    if isinstance(target, DexFile) and is_dex_container(target.data):
        # Version 041: one physical file, several logical DEX files.
        return DexContainer(target.data, target.name).dex_files
    return [target]


# ----------------------------------------------------------------------
# commands
# ----------------------------------------------------------------------
def cmd_info(args: argparse.Namespace) -> int:
    from .apk import ApkFile

    target = _open(args.file)
    if isinstance(target, ApkFile):
        print("APK: %s" % args.file)
        print("  entries : %d" % len(target.list_entries()))
        print("  dex     : %s" % ", ".join(target.dex_names))
        for name, dex in target.iter_dex():
            _print_dex_info(name, dex)
    else:
        for dex in _dex_list(target):
            _print_dex_info(dex.name or args.file, dex)
    return 0


def _print_dex_info(name: str, dex) -> None:
    header = dex.header
    print("\n%s" % name)
    print("  version        : %s" % header.version_string)
    if header.has_container:
        print("  container      : 0x%x bytes (this header at 0x%x)"
              % (header.container_size, header.header_offset))
        print("  logical size   : 0x%x bytes" % header.file_size)
    print("  size           : %d bytes" % len(dex.data))
    print("  checksum       : 0x%08x %s" % (header.checksum, "ok" if dex.checksum_ok() else "MISMATCH"))
    print("  signature      : %s" % ("ok" if dex.signature_ok() else "MISMATCH"))
    print("  strings/types  : %d / %d" % (len(dex.strings), len(dex.types)))
    print("  protos         : %d" % len(dex.protos))
    print("  fields/methods : %d / %d" % (len(dex.fields), len(dex.methods)))
    print("  classes        : %d" % len(dex.classes))
    if dex.method_handles:
        print("  method handles : %d" % len(dex.method_handles))
    if dex.call_sites:
        print("  call sites     : %d" % len(dex.call_sites))


def cmd_verify(args: argparse.Namespace) -> int:
    from .apk import ApkFile
    from .container import open_container

    target = _open(args.file)
    failures = 0
    if not isinstance(target, ApkFile) and target.header.has_container:
        # Whole file: verifies every logical DEX plus the container-wide rules.
        container = open_container(args.file)
        issues = container.verify(deep=not args.shallow)
        label = container.name or args.file
        errors = [issue for issue in issues if issue.severity == "error"]
        if not issues:
            print("%s: OK (no issues, %d logical file(s))" % (label, len(container)))
            return 0
        print(
            "%s: %d error(s), %d warning(s) across %d logical file(s)"
            % (label, len(errors), len(issues) - len(errors), len(container))
        )
        for issue in issues[: args.limit]:
            print("  " + str(issue))
        if len(issues) > args.limit:
            print("  ... %d more" % (len(issues) - args.limit))
        return 1 if errors else 0
    for dex in _dex_list(target):
        issues = dex.verify(deep=not args.shallow)
        label = getattr(dex, "name", None) or args.file
        if not issues:
            print("%s: OK (no issues)" % label)
            continue
        errors = [issue for issue in issues if issue.severity == "error"]
        warnings = [issue for issue in issues if issue.severity != "error"]
        print("%s: %d error(s), %d warning(s)" % (label, len(errors), len(warnings)))
        for issue in issues[: args.limit]:
            print("  " + str(issue))
        if len(issues) > args.limit:
            print("  ... %d more" % (len(issues) - args.limit))
        failures += len(errors)
    return 1 if failures else 0


def cmd_stats(args: argparse.Namespace) -> int:
    from .analysis import dex_statistics

    target = _open(args.file)
    payload: Dict[str, Any] = {}
    for dex in _dex_list(target):
        key = getattr(dex, "name", None) or "classes.dex"
        payload[key] = dex_statistics(dex)
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0
    for name, stats in payload.items():
        print("%s:" % name)
        for key in sorted(stats):
            value = stats[key]
            if isinstance(value, float):
                print("  %-18s %.2f" % (key, value))
            else:
                print("  %-18s %s" % (key, value))
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    from .descriptors import descriptor_to_java

    target = _open(args.file)
    count = 0
    needle = args.filter.lower() if args.filter else None
    for dex in _dex_list(target):
        for class_def in dex.classes:
            name = class_def.class_type
            class_matches = needle is None or needle in name.lower()
            if args.what == "classes":
                if not class_matches:
                    continue
                print("%s  %s" % (class_def.access_flags_string, name))
                count += 1
                continue
            if args.what == "fields":
                for field in class_def.fields:
                    if needle is not None and needle not in field.name.lower():
                        continue
                    print("%s  %s->%s:%s" % (field.access_flags_string, name, field.name, field.type))
                    count += 1
                continue
            for method in class_def.methods:
                if needle is not None and needle not in method.name.lower():
                    continue
                print(
                    "%s  %s->%s(%s)%s"
                    % (
                        method.access_flags_string,
                        name,
                        method.name,
                        "".join(method.parameters),
                        method.return_type,
                    )
                )
                count += 1
    print("# %d item(s)" % count)
    return 0


def cmd_dump(args: argparse.Namespace) -> int:
    from .apk import ApkFile
    from .patching import disassemble_to_text

    target = _open(args.file)
    if isinstance(target, ApkFile):
        candidates = [target.get_dex(args.dex)]
    else:
        candidates = _dex_list(target)
    matches = 0
    for dex in candidates:
        for class_def in dex.classes:
            for method in class_def.methods:
                descriptor = method.ref.descriptor
                if method.name != args.method and descriptor != args.method:
                    continue
                print("; %s" % descriptor)
                print(disassemble_to_text(method, dex))
                print()
                matches += 1
    if not matches:
        print("method %r not found" % args.method, file=sys.stderr)
        return 2
    return 0


def cmd_dex(args: argparse.Namespace) -> int:
    from .apk import ApkFile

    target = _open(args.file)
    if not isinstance(target, ApkFile):
        print("%s is not an APK" % args.file, file=sys.stderr)
        return 2
    os.makedirs(args.output, exist_ok=True)
    written = 0
    for name in target.dex_names:
        destination = os.path.join(args.output, os.path.basename(name))
        with open(destination, "wb") as handle:
            handle.write(target.read_entry(name))
        print("wrote %s (%d bytes)" % (destination, os.path.getsize(destination)))
        written += 1
    return 0 if written else 2


def cmd_apk(args: argparse.Namespace) -> int:
    from .apk import ApkFile

    target = _open(args.file)
    if not isinstance(target, ApkFile):
        print("%s is not an APK" % args.file, file=sys.stderr)
        return 2
    summary = target.summary()
    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0
    print("APK %s (%d bytes, %d entries)" % (args.file, summary["size"], summary["entries"]))
    for dex in summary["dex_files"]:
        if "error" in dex:
            print("  %s: ERROR %s" % (dex["name"], dex["error"]))
        else:
            print(
                "  %s: %d bytes, %d classes, %d methods, %d strings"
                % (dex["name"], dex.get("file_size", 0), dex["classes"], dex["methods"], dex["strings"])
            )
    if args.entries:
        for name in target.list_entries():
            print("  %s" % name)
    return 0


def cmd_rebuild(args: argparse.Namespace) -> int:
    target = _open(args.file)
    from .dexfile import DexFile
    from .errors import DexError

    if not isinstance(target, DexFile):
        print("rebuild expects a single DEX file", file=sys.stderr)
        return 2
    try:
        data = target.to_bytes(preserve_layout=args.preserve_layout)
    except DexError as exc:
        print("cannot rebuild %s: %s" % (args.file, exc), file=sys.stderr)
        return 2
    with open(args.output, "wb") as handle:
        handle.write(data)
    print(
        "wrote %s (%d bytes, %s)"
        % (args.output, len(data), "layout preserved" if args.preserve_layout else "canonical rebuild")
    )
    rebuilt = DexFile(data, args.output)
    issues = rebuilt.verify(deep=True)
    print("verification: %s" % ("OK" if not issues else "%d issue(s)" % len(issues)))
    for issue in issues[:10]:
        print("  %s" % issue)
    return 0 if not issues else 1


def cmd_diff(args: argparse.Namespace) -> int:
    from .dexfile import DexFile

    left = DexFile.from_file(args.left)
    right = DexFile.from_file(args.right)
    left_classes = {class_def.class_type: class_def for class_def in left.classes}
    right_classes = {class_def.class_type: class_def for class_def in right.classes}
    only_left = sorted(set(left_classes) - set(right_classes))
    only_right = sorted(set(right_classes) - set(left_classes))
    changed_methods = 0
    for class_type in sorted(set(left_classes) & set(right_classes)):
        left_methods = {m.ref.descriptor: m for m in left_classes[class_type].methods}
        right_methods = {m.ref.descriptor: m for m in right_classes[class_type].methods}
        for descriptor in sorted(set(left_methods) & set(right_methods)):
            a = left_methods[descriptor].implementation()
            b = right_methods[descriptor].implementation()
            if (a is None) != (b is None):
                changed_methods += 1
                continue
            if a is not None and a.assemble() != b.assemble():
                changed_methods += 1
    print("classes only in left  : %d" % len(only_left))
    for name in only_left[: args.limit]:
        print("  - %s" % name)
    print("classes only in right : %d" % len(only_right))
    for name in only_right[: args.limit]:
        print("  + %s" % name)
    print("methods with different bytecode: %d" % changed_methods)
    return 0


def cmd_strings(args: argparse.Namespace) -> int:
    target = _open(args.file)
    for dex in _dex_list(target):
        for value in dex.strings:
            if args.filter and args.filter not in value:
                continue
            print(value)
    return 0


# ----------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pydex",
        description="Pure Python DEX/APK manipulation toolkit (PyDex %s)" % __version__,
    )
    parser.add_argument("--version", action="version", version="PyDex %s" % __version__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    info = subparsers.add_parser("info", help="show header and pool summary")
    info.add_argument("file")
    info.set_defaults(func=cmd_info)

    verify = subparsers.add_parser("verify", help="verify checksum, signature and structures")
    verify.add_argument("file")
    verify.add_argument("--shallow", action="store_true", help="skip bytecode decoding")
    verify.add_argument("--limit", type=int, default=20)
    verify.set_defaults(func=cmd_verify)

    stats = subparsers.add_parser("stats", help="instruction and pool statistics")
    stats.add_argument("file")
    stats.add_argument("--json", action="store_true")
    stats.set_defaults(func=cmd_stats)

    listing = subparsers.add_parser("list", help="list classes, methods or fields")
    listing.add_argument("file")
    listing.add_argument("what", choices=("classes", "methods", "fields"))
    listing.add_argument("--filter", default=None)
    listing.set_defaults(func=cmd_list)

    dump = subparsers.add_parser("dump", help="disassemble a method")
    dump.add_argument("file")
    dump.add_argument("method", help="method name or full descriptor")
    dump.add_argument("--dex", default="classes.dex")
    dump.set_defaults(func=cmd_dump)

    dex = subparsers.add_parser("dex", help="extract DEX files from an APK")
    dex.add_argument("file")
    dex.add_argument("-o", "--output", default="dex_out")
    dex.set_defaults(func=cmd_dex)

    apk = subparsers.add_parser("apk", help="APK summary")
    apk.add_argument("file")
    apk.add_argument("--entries", action="store_true")
    apk.add_argument("--json", action="store_true")
    apk.set_defaults(func=cmd_apk)

    rebuild = subparsers.add_parser("rebuild", help="rewrite a DEX file")
    rebuild.add_argument("file")
    rebuild.add_argument("-o", "--output", default="rebuilt.dex")
    rebuild.add_argument(
        "--canonical",
        action="store_true",
        help="full rebuild with sorted pools instead of preserving the layout",
    )
    rebuild.set_defaults(func=cmd_rebuild, preserve_layout=True)

    diff = subparsers.add_parser("diff", help="structurally compare two DEX files")
    diff.add_argument("left")
    diff.add_argument("right")
    diff.add_argument("--limit", type=int, default=20)
    diff.set_defaults(func=cmd_diff)

    strings = subparsers.add_parser("strings", help="list strings in the pool")
    strings.add_argument("file")
    strings.add_argument("--filter", default=None)
    strings.set_defaults(func=cmd_strings)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "rebuild":
        args.preserve_layout = not args.canonical
    try:
        return int(args.func(args))
    except BrokenPipeError:  # pragma: no cover - piping into head
        return 0
    except OSError as exc:
        # unreadable / missing input is a user error, not a crash
        print("error: %s" % exc, file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        from .errors import DexError

        if isinstance(exc, DexError):
            print("error: %s" % exc, file=sys.stderr)
            return 1
        raise


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
