#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""检查总行覆盖率最低阈值。

优先解析 gcovr Cobertura XML 根节点 line-rate（0-1），兼容回退解析 gcovr
--print-summary 文本（lines: xx.x% (...)，大小写/空白不敏感）。
"""
import argparse
import os
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def emit_error(msg: str) -> None:
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::error title=Coverage threshold::{msg}")
    else:
        print(f"[ERROR] {msg}")


def coverage_from_xml(path: Path):
    try:
        root = ET.parse(path).getroot()
    except Exception as exc:
        emit_error(f"cannot parse coverage XML {path}: {exc}")
        return None
    rate = root.attrib.get("line-rate")
    if rate is None:
        emit_error(f"coverage XML {path} has no line-rate attribute")
        return None
    try:
        return float(rate) * 100.0
    except ValueError:
        emit_error(f"invalid line-rate in coverage XML: {rate!r}")
        return None


def coverage_from_summary(path: Path):
    if not path.exists():
        emit_error(f"coverage summary file not found: {path}")
        return None
    text = path.read_text(encoding="utf-8", errors="replace")
    patterns = [
        r"^\s*lines\s*:\s*([0-9]+(?:\.[0-9]+)?)\s*%",
        r"^\s*TOTAL\s+\d+\s+\d+\s+([0-9]+(?:\.[0-9]+)?)\s*%",
    ]
    for pat in patterns:
        m = re.search(pat, text, re.M | re.I)
        if m:
            return float(m.group(1))
    emit_error("cannot parse total line coverage from gcovr summary/XML")
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--summary", help="gcovr --print-summary output file")
    ap.add_argument("--xml", help="gcovr Cobertura XML report (preferred)")
    ap.add_argument("--min-line", type=float, required=True, help="minimum total line coverage percent")
    args = ap.parse_args()

    if not args.xml and not args.summary:
        emit_error("either --xml or --summary is required")
        return 1

    actual = None
    source = None
    if args.xml:
        xml_path = Path(args.xml)
        if xml_path.exists():
            actual = coverage_from_xml(xml_path)
            source = "xml"
        elif not args.summary:
            emit_error(f"coverage XML not found: {xml_path}")
            return 1
    if actual is None and args.summary:
        actual = coverage_from_summary(Path(args.summary))
        source = "summary"
    if actual is None:
        return 1

    print(f"[INFO] total line coverage: {actual:.1f}% (source={source}, minimum required: {args.min_line:.1f}%)")
    if actual + 1e-9 < args.min_line:
        emit_error(f"line coverage {actual:.1f}% is below minimum {args.min_line:.1f}%")
        return 1
    print("[OK] total line coverage threshold passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
