#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Create a release archive from an installed CMake prefix.

Archive layout (top-level directory included):
  SymphonySQLite-<version>-<platform>/
    include/ bin/ lib/ lib/cmake/SymphonySQLite/
    LICENSE THIRD-PARTY-NOTICES.md README.md README.en.md CHANGELOG.md
"""
from __future__ import annotations

import argparse
import re
import shutil
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

PACKAGE_DOCS = (
    "LICENSE",
    "THIRD-PARTY-NOTICES.md",
    "README.md",
    "README.en.md",
    "CHANGELOG.md",
)
PACKAGE_EXTRA_DOCS = (
    ("docs/release.md", "docs/release.md"),
    ("docs/commit-gates.md", "docs/commit-gates.md"),
)


def read_project_version(repo_root: Path) -> str:
    cmake = (repo_root / "CMakeLists.txt").read_text(encoding="utf-8", errors="replace")
    match = re.search(
        r"project\s*\(\s*SymphonySQLite\s+VERSION\s+([0-9]+\.[0-9]+\.[0-9]+)",
        cmake,
    )
    if not match:
        raise RuntimeError("cannot parse project version from CMakeLists.txt")
    return match.group(1)


def create_tar_gz(source_root: Path, archive_path: Path) -> None:
    with tarfile.open(archive_path, "w:gz") as tar:
        tar.add(str(source_root), arcname=source_root.name)


def create_zip(source_root: Path, archive_path: Path) -> None:
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(source_root.rglob("*")):
            arcname = str(path.relative_to(source_root.parent)).replace("\\", "/")
            if path.is_dir():
                info = zipfile.ZipInfo(arcname + "/")
                info.external_attr = (0o40755 << 16)
                zf.writestr(info, b"")
            else:
                zf.write(path, arcname)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", default="", help="Defaults to CMake project version")
    parser.add_argument("--platform", required=True, help="e.g. linux-x64-gcc or linux-x64-gcc-static")
    parser.add_argument("--stage", required=True, help="Installed CMake prefix")
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--format", choices=("zip", "tar.gz"), required=True)
    parser.add_argument("--repo-root", default="", help="Repository root for docs (default: auto)")
    args = parser.parse_args()

    repo_root = Path(args.repo_root).resolve() if args.repo_root else Path(__file__).resolve().parent.parent
    version = args.version or read_project_version(repo_root)
    stage = Path(args.stage).resolve()
    if not stage.is_dir():
        raise RuntimeError(f"stage directory does not exist: {stage}")
    output_dir = Path(args.output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    top_name = f"SymphonySQLite-{version}-{args.platform}"
    archive_path = output_dir / f"{top_name}.{args.format}"
    if archive_path.exists():
        archive_path.unlink()

    with tempfile.TemporaryDirectory(prefix="symphonysqlite-package-") as tmp:
        package_root = Path(tmp) / top_name
        shutil.copytree(stage, package_root)
        # Ensure deterministic release docs at the package root.
        for doc in PACKAGE_DOCS:
            src = repo_root / doc
            if not src.is_file():
                raise RuntimeError(f"required release doc not found: {src}")
            shutil.copy2(src, package_root / doc)
        for src_rel, dest_rel in PACKAGE_EXTRA_DOCS:
            src = repo_root / src_rel
            if not src.is_file():
                raise RuntimeError(f"required release doc not found: {src}")
            dest = package_root / dest_rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
        if args.format == "tar.gz":
            create_tar_gz(package_root, archive_path)
        else:
            create_zip(package_root, archive_path)

    size_mb = archive_path.stat().st_size / (1024 * 1024)
    print(f"[package] created {archive_path} ({size_mb:.2f} MiB)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"[package] ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
