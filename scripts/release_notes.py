#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generate GitHub Release notes from the matching CHANGELOG section."""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path


def read_project_version(repo_root: Path) -> str:
    cmake = (repo_root / "CMakeLists.txt").read_text(encoding="utf-8", errors="replace")
    match = re.search(
        r"project\s*\(\s*SymphonySQLite\s+VERSION\s+([0-9]+\.[0-9]+\.[0-9]+)",
        cmake,
    )
    if not match:
        raise RuntimeError("cannot parse project version from CMakeLists.txt")
    return match.group(1)


def extract_section(changelog: str, version: str) -> str:
    lines = changelog.splitlines()
    start = None
    heading_re = re.compile(r"^##\s+\[([0-9]+\.[0-9]+\.[0-9]+)\]")
    for idx, line in enumerate(lines):
        match = heading_re.match(line)
        if match and match.group(1) == version:
            start = idx
            break
    if start is None:
        raise RuntimeError(f"CHANGELOG section for version {version} not found")
    end = len(lines)
    for idx in range(start + 1, len(lines)):
        if heading_re.match(lines[idx]):
            end = idx
            break
    return "\n".join(lines[start:end]).rstrip() + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", default="", help="Defaults to CMake project version")
    parser.add_argument("--changelog", default="CHANGELOG.md")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    version = args.version or read_project_version(repo_root)
    changelog = Path(args.changelog).read_text(encoding="utf-8", errors="replace")
    section = extract_section(changelog, version)
    if "### Compatibility / Data Format" not in section:
        raise RuntimeError("release notes section is missing Compatibility / Data Format")
    body = (
        f"# SymphonySQLite v{version}\n\n"
        f"Release {version}. See the version section below and the bundled "
        "`CHANGELOG.md` for complete bilingual notes.\n\n"
        f"{section}\n"
        "\n## Release assets\n\n"
        "- Shared packages: Linux GCC, Windows MinGW64, Windows MSVC 2022\n"
        "- Static package: Linux GCC (`-static`, requires OpenSSL and Threads at link time)\n"
        "- `SHA256SUMS` covers every uploaded archive\n"
        "- Runtime notes: see `README.md` / `README.en.md` (bundled SymphonyCrypto runtime is self-contained; OpenSSL 4 is statically linked on Linux)\n"
    )
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(body, encoding="utf-8")
    print(f"[release-notes] wrote {out} ({len(body.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"[release-notes] ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
