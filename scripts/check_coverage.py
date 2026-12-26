#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""解析 gcovr --print-summary 输出并检查总行覆盖率最低阈值。"""
import argparse
import os
import re
import sys
from pathlib import Path


def emit_error(msg: str) -> None:
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::error title=Coverage threshold::{msg}")
    else:
        print(f"[ERROR] {msg}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--summary", required=True, help="gcovr --print-summary output file")
    ap.add_argument("--min-line", type=float, required=True, help="minimum total line coverage percent")
    args = ap.parse_args()

    path = Path(args.summary)
    if not path.exists():
        emit_error(f"coverage summary file not found: {path}")
        return 1
    text = path.read_text(encoding="utf-8", errors="replace")

    m = re.search(r"^\s*lines:\s*([0-9]+(?:\.[0-9]+)?)%", text, re.M)
    if not m:
        # 兼容部分 gcovr 版本的 TOTAL 表格输出
        m = re.search(r"^\s*TOTAL\s+\d+\s+\d+\s+([0-9]+(?:\.[0-9]+)?)%", text, re.M)
    if not m:
        emit_error("cannot parse total line coverage from gcovr summary")
        return 1

    actual = float(m.group(1))
    print(f"[INFO] total line coverage: {actual:.1f}% (minimum required: {args.min_line:.1f}%)")
    if actual + 1e-9 < args.min_line:
        emit_error(f"line coverage {actual:.1f}% is below minimum {args.min_line:.1f}%")
        return 1
    print("[OK] total line coverage threshold passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
