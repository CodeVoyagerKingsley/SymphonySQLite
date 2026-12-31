#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SymphonySQLite RAII ownership gate (plans/26).

Checks added lines in staged src/* files for new raw owning allocations.
C ABI boundary exceptions must be marked with `RAII-EXEMPT: <reason>` on the
same line. Existing untouched code is not reported.
"""
import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW_PATTERNS = [
    ("raw new", re.compile(r"(?<![A-Za-z0-9_])new(?![A-Za-z0-9_])")),
    ("raw delete", re.compile(r"(?<![A-Za-z0-9_])delete(?![A-Za-z0-9_])")),
    ("malloc", re.compile(r"(?<![A-Za-z0-9_])malloc\s*\(")),
    ("calloc", re.compile(r"(?<![A-Za-z0-9_])calloc\s*\(")),
    ("free", re.compile(r"(?<![A-Za-z0-9_])free\s*\(")),
    ("strdup", re.compile(r"(?<![A-Za-z0-9_])strdup\s*\(")),
]
EXEMPT_RE = re.compile(r"RAII-EXEMPT:\s*\S+")


def git(args):
    return subprocess.run(["git"] + args, cwd=str(ROOT), capture_output=True, text=True,
                          encoding="utf-8", errors="replace")


def staged_src_files():
    proc = git(["diff", "--cached", "--name-only", "--diff-filter=ACMR"])
    if proc.returncode != 0:
        return []
    out = []
    for line in proc.stdout.splitlines():
        rel = line.strip().replace("\\", "/")
        if rel.startswith("src/") and rel.endswith((".cpp", ".h", ".hpp", ".cc")):
            out.append(rel)
    return sorted(set(out))


def check_files(files):
    violations = []
    for rel in files:
        proc = git(["diff", "--cached", "-U0", "--", rel])
        if proc.returncode != 0:
            continue
        new_line = 0
        for raw in proc.stdout.splitlines():
            if raw.startswith("@@"):
                m = re.search(r"\+(\d+)", raw)
                new_line = int(m.group(1)) if m else 0
                continue
            if raw.startswith("+++") or raw.startswith("---"):
                continue
            if raw.startswith("+"):
                text = raw[1:]
                lineno = new_line
                new_line += 1
                if EXEMPT_RE.search(text):
                    continue
                if re.search(r"=\s*delete\s*;", text):
                    continue
                for name, pat in RAW_PATTERNS:
                    if pat.search(text):
                        violations.append(f"{rel}:{lineno}: {name}: {text.strip()[:180]}")
                        break
            elif not raw.startswith("-"):
                new_line += 1
    return violations


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--all", action="store_true", help="check all tracked src files against HEAD (advisory)")
    ap.add_argument("files", nargs="*", help="explicit files (default: staged src files)")
    args = ap.parse_args()
    files = args.files or staged_src_files()
    if args.all and not args.files:
        proc = git(["ls-files", "src"])
        files = [x for x in proc.stdout.splitlines() if x.endswith((".cpp", ".h", ".hpp", ".cc"))]
        print("[raii] --all advisory mode only checks staged diff; use explicit files for review")
    violations = check_files(files)
    if violations:
        for v in violations:
            print(f"[raii] {v}", file=sys.stderr)
        print("[raii] blocked: wrap resource in RAII or mark C ABI boundary with `RAII-EXEMPT: <reason>`",
              file=sys.stderr)
        return 1
    if files:
        print(f"[raii] OK ({len(files)} file(s) checked)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
