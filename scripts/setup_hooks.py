#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Enable repository hooks for SymphonySQLite (plans/20)."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOOKS = ("pre-commit", "commit-msg", "pre-push")


def git(args):
    return subprocess.run(["git"] + args, cwd=str(ROOT), capture_output=True, text=True,
                          encoding="utf-8", errors="replace")


def main() -> int:
    check_only = "--check" in sys.argv[1:]
    hook_dir = ROOT / ".githooks"
    missing = [name for name in HOOKS if not (hook_dir / name).is_file()]
    if missing:
        print(f"[setup_hooks] missing hook files: {', '.join(missing)}", file=sys.stderr)
        return 1

    if not check_only:
        proc = git(["config", "core.hooksPath", ".githooks"])
        if proc.returncode != 0:
            print(f"[setup_hooks] failed to set core.hooksPath: {proc.stderr.strip()}", file=sys.stderr)
            return 1

    current = git(["config", "--get", "core.hooksPath"])
    configured = current.stdout.strip() if current.returncode == 0 else ""
    if configured != ".githooks":
        print(f"[setup_hooks] core.hooksPath={configured!r}; run 'python scripts/setup_hooks.py'", file=sys.stderr)
        return 1
    if check_only:
        print("[setup_hooks] OK: core.hooksPath=.githooks and hook files present")
        return 0
    print("[setup_hooks] enabled core.hooksPath=.githooks (pre-commit, commit-msg, pre-push)")
    print("[setup_hooks] --no-verify / --skip-tests are forbidden by BS-004")
    return 0


if __name__ == "__main__":
    sys.exit(main())
