#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Validate SymphonySQLite bilingual Conventional Commit messages (BS-008/plans/20)."""
import re
import sys
from pathlib import Path

SUBJECT_RE = re.compile(
    r"^(feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)"
    r"(\([A-Za-z0-9_.\-]+\))?!?: \S.*$"
)


def main() -> int:
    if len(sys.argv) != 2:
        print("[commit-msg] usage: check_commit_message.py <message-file>", file=sys.stderr)
        return 1
    path = Path(sys.argv[1])
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"[commit-msg] cannot read message file: {exc}", file=sys.stderr)
        return 1

    lines = [line.rstrip("\r\n") for line in text.splitlines()]
    content = [line for line in lines if line.strip() and not line.lstrip().startswith("#")]
    if not content:
        print("[commit-msg] empty commit message", file=sys.stderr)
        return 1

    subject = content[0].strip()
    if subject.startswith("Merge ") or subject.startswith('Revert "'):
        return 0

    errors = []
    if " | " not in subject:
        errors.append("subject must be bilingual in the form 'EN | CN' (Conventional Commit on both sides)")
    else:
        en, cn = subject.split(" | ", 1)
        if not en.strip() or not cn.strip():
            errors.append("both English and Chinese subjects must be non-empty")
        if en.strip() and not SUBJECT_RE.match(en.strip()):
            errors.append(f"English subject is not a valid Conventional Commit: {en.strip()!r}")
        if cn.strip() and not SUBJECT_RE.match(cn.strip()):
            errors.append(f"Chinese subject is not a valid Conventional Commit: {cn.strip()!r}")

    # BS-008: bullet items should also be bilingual EN | CN; keep non-bullet body lines flexible.
    for idx, line in enumerate(content[1:], start=2):
        stripped = line.strip()
        if stripped.startswith("- ") and " | " not in stripped:
            errors.append(f"body bullet line {idx} must be bilingual 'EN | CN'")

    if errors:
        for e in errors:
            print(f"[commit-msg] error: {e}", file=sys.stderr)
        print("[commit-msg] expected example: feat: add feature | feat: 新增功能", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
