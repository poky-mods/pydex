#!/usr/bin/env python3
"""Build the GitHub release body for a tag from the curated CHANGELOG.md.

Release notes are the hand-written ``## <version>`` section of CHANGELOG.md,
not ``gh release create --generate-notes``: this repo commits straight to
``main`` without pull requests, so GitHub's generator has no PRs to summarise
and emits nothing but a "Full Changelog" link. A curated section is also the
text users actually want (breaking changes, behaviour fixes).

Usage:
    python tools/release_notes.py <version> <tag> [prev-tag] [repo] [changelog]

Writes the markdown body to stdout. Exits non-zero when the section is missing
or empty, so a release can never publish blank notes.
"""
from __future__ import annotations

import pathlib
import re
import sys

DIST_NAME = "pydex"


def extract_section(changelog: pathlib.Path, version: str) -> str:
    """Return the body of the ``## <version>`` section of *changelog*.

    The lookahead stops ``1.0.1`` from matching a ``1.0.10`` heading, which a
    naive prefix or substring search would do.
    """
    lines = changelog.read_text(encoding="utf-8").splitlines()
    heading = re.compile(r"^##\s+%s(?![\d.])" % re.escape(version))
    start = next((i for i, line in enumerate(lines) if heading.match(line)), None)
    if start is None:
        raise SystemExit(
            "CHANGELOG.md has no '## %s' section - refusing to publish empty notes"
            % version
        )

    body = []
    for line in lines[start + 1:]:
        if line.startswith("## "):
            break
        body.append(line)

    text = "\n".join(body).strip()
    if not text:
        raise SystemExit("CHANGELOG.md section for %s is empty" % version)
    return text


def build_notes(
    version: str,
    tag: str,
    prev_tag: str = "",
    repo: str = "",
    changelog: str = "CHANGELOG.md",
) -> str:
    parts = [extract_section(pathlib.Path(changelog), version)]

    parts.append("")
    parts.append("---")
    parts.append("")
    parts.append("### Install")
    parts.append("")
    parts.append("```sh")
    parts.append("pip install %s-%s-py3-none-any.whl" % (DIST_NAME, version))
    parts.append("```")
    parts.append("")
    parts.append("Verify the download against the attached `SHA256SUMS.txt`:")
    parts.append("")
    parts.append("```sh")
    parts.append("sha256sum -c SHA256SUMS.txt")
    parts.append("```")

    if prev_tag and repo:
        parts.append("")
        parts.append(
            "**Full changelog**: https://github.com/%s/compare/%s...%s"
            % (repo, prev_tag, tag)
        )

    return "\n".join(parts) + "\n"


def main(argv: list) -> int:
    if len(argv) < 3:
        sys.stderr.write(__doc__)
        return 2
    version = argv[1]
    tag = argv[2]
    prev_tag = argv[3] if len(argv) > 3 else ""
    repo = argv[4] if len(argv) > 4 else ""
    changelog = argv[5] if len(argv) > 5 else "CHANGELOG.md"
    sys.stdout.write(build_notes(version, tag, prev_tag, repo, changelog))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
