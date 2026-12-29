#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Verify release archives, bundled docs/runtime libraries and SHA256SUMS."""
from __future__ import annotations

import argparse
import hashlib
import sys
import tarfile
import zipfile
from pathlib import Path

REQUIRED_COMMON = (
    "LICENSE",
    "THIRD-PARTY-NOTICES.md",
    "README.md",
    "README.en.md",
    "CHANGELOG.md",
    "include/SymphonySQLite.h",
    "include/SymColCrypto.h",
    "include/SymphonySQLiteExport.h",
    "lib/cmake/SymphonySQLite/SymphonySQLiteConfig.cmake",
    "lib/cmake/SymphonySQLite/SymphonySQLiteConfigVersion.cmake",
    "lib/cmake/SymphonySQLite/SymphonySQLiteTargets.cmake",
)


def archive_entries(path: Path):
    names = []
    docs = {}
    if path.suffix == ".zip":
        with zipfile.ZipFile(path, "r") as zf:
            bad = zf.testzip()
            if bad:
                raise RuntimeError(f"{path.name}: corrupt zip entry {bad}")
            for info in zf.infolist():
                names.append(info.filename)
            for wanted in ("README.md", "README.en.md", "THIRD-PARTY-NOTICES.md", "CHANGELOG.md"):
                matches = [n for n in names if n.endswith("/" + wanted)]
                if matches:
                    docs[wanted] = zf.read(matches[0]).decode("utf-8", errors="replace")
    else:
        with tarfile.open(path, "r:gz") as tf:
            members = tf.getmembers()
            for member in members:
                names.append(member.name)
            for wanted in ("README.md", "README.en.md", "THIRD-PARTY-NOTICES.md", "CHANGELOG.md"):
                matches = [m for m in members if m.isfile() and m.name.endswith("/" + wanted)]
                if matches:
                    fh = tf.extractfile(matches[0])
                    if fh is not None:
                        docs[wanted] = fh.read().decode("utf-8", errors="replace")
    return names, docs


def verify_archive(path: Path) -> None:
    names, docs = archive_entries(path)
    if not names:
        raise RuntimeError(f"{path.name}: empty archive")
    top = names[0].split("/", 1)[0]
    if not top.startswith("SymphonySQLite-"):
        raise RuntimeError(f"{path.name}: unexpected top-level folder {top!r}")
    normalized = {n.rstrip("/") for n in names}
    for required in REQUIRED_COMMON:
        full = f"{top}/{required}"
        if full not in normalized:
            raise RuntimeError(f"{path.name}: missing {required}")
    if not any(n.endswith(("/bin/SymphonyCrypto.dll", "/bin/libsymphonycrypto.so")) for n in normalized):
        raise RuntimeError(f"{path.name}: SymphonyCrypto runtime library missing from bin/")
    if not any(n.endswith((".dll", ".so", ".so.2", ".a", ".lib", ".dll.a")) for n in normalized):
        raise RuntimeError(f"{path.name}: library binary missing")
    is_static = "-static" in path.name
    if is_static and not any(n.endswith(("/lib/libSymphonySQLite.a", "/lib/SymphonySQLite.lib")) for n in normalized):
        raise RuntimeError(f"{path.name}: static library missing from lib/")
    if not is_static and not any(
        n.endswith(("/bin/SymphonySQLite.dll", "/bin/libSymphonySQLite.dll", "/lib/libSymphonySQLite.so", "/lib/libSymphonySQLite.so.2"))
        for n in normalized
    ):
        raise RuntimeError(f"{path.name}: shared library missing")
    for readme_name in ("README.md", "README.en.md"):
        text = docs.get(readme_name, "")
        if "SymphonyCrypto" not in text or "OpenSSL" not in text:
            raise RuntimeError(f"{path.name}: {readme_name} runtime dependency notes missing")
    print(f"[verify] OK {path.name} ({len(names)} entries)")


def verify_checksums(dist_dir: Path) -> None:
    sums = dist_dir / "SHA256SUMS"
    if not sums.is_file():
        raise RuntimeError("SHA256SUMS missing")
    seen = set()
    for line in sums.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) != 2:
            raise RuntimeError(f"invalid SHA256SUMS line: {line!r}")
        expected, filename = parts
        name = filename.lstrip("*")
        target = dist_dir / name
        if not target.is_file():
            raise RuntimeError(f"SHA256SUMS references missing file: {name}")
        actual = hashlib.sha256(target.read_bytes()).hexdigest()
        if actual.lower() != expected.lower():
            raise RuntimeError(f"SHA256 mismatch for {name}")
        seen.add(name)
    archives = {p.name for p in dist_dir.iterdir() if p.name.endswith((".zip", ".tar.gz"))}
    if not archives:
        raise RuntimeError("no release archives found in dist directory")
    if seen != archives:
        raise RuntimeError(f"SHA256SUMS coverage mismatch: sums={sorted(seen)} archives={sorted(archives)}")
    print(f"[verify] OK SHA256SUMS covers {len(archives)} archive(s)")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist-dir", required=True)
    args = parser.parse_args()
    dist_dir = Path(args.dist_dir).resolve()
    archives = sorted(p for p in dist_dir.iterdir() if p.name.endswith((".zip", ".tar.gz")))
    if not archives:
        raise RuntimeError(f"no archives found in {dist_dir}")
    for archive in archives:
        verify_archive(archive)
    verify_checksums(dist_dir)
    print(f"[verify] PASS {len(archives)} archive(s) in {dist_dir}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"[verify] ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
