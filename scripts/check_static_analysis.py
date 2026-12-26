#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""静态分析结果与 baseline 对比脚本。

支持 clang-tidy 文本输出与 cppcheck XML 输出；只比较 error/warning 级别，
baseline 之外的新增严重问题返回非零退出码并在 GitHub Actions 上输出 ::error 注解。

用法：
  python scripts/check_static_analysis.py --tool clang-tidy --input clang-tidy.log --baseline ci/baselines/clang-tidy.json
  python scripts/check_static_analysis.py --tool cppcheck --input cppcheck.xml --baseline ci/baselines/cppcheck.json
  python scripts/check_static_analysis.py --tool ... --input ... --baseline ... --update-baseline
"""
import argparse
import collections
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
CLANG_TIDY_RE = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+):(?P<col>\d+):\s+"
    r"(?P<severity>warning|error|remark|note):\s+(?P<msg>.*?)(?:\s+\[(?P<check>[^\]]+)\])?$"
)
GATED_SEVERITIES = {"warning", "error"}


def normalize_path(raw: str) -> str:
    p = raw.strip().replace("\\", "/")
    if not p:
        return ""
    # 统一取仓库根相对路径（src/、include/、test/ 开头）
    for marker in ("/src/", "/include/", "/test/"):
        idx = p.find(marker)
        if idx >= 0:
            p = p[idx + 1:]
            break
    p = p.lstrip("./")
    if p.startswith("3rdparty/") or "/3rdparty/" in f"/{p}":
        return ""
    if p.startswith(("src/", "include/", "test/")):
        return p
    return ""


def normalize_msg(msg: str) -> str:
    return re.sub(r"\s+", " ", msg.strip())


def parse_clang_tidy(path: Path):
    findings = []
    if not path.exists():
        return findings
    text = path.read_text(encoding="utf-8", errors="replace")
    for raw_line in text.splitlines():
        line = ANSI_RE.sub("", raw_line)
        m = CLANG_TIDY_RE.match(line.strip())
        if not m:
            continue
        severity = m.group("severity")
        if severity not in GATED_SEVERITIES:
            continue
        file_rel = normalize_path(m.group("file"))
        if not file_rel:
            continue
        findings.append({
            "file": file_rel,
            "line": int(m.group("line")),
            "col": int(m.group("col")),
            "severity": severity,
            "check": m.group("check") or "clang-tidy",
            "message": normalize_msg(m.group("msg")),
        })
    return findings


def parse_cppcheck(path: Path):
    findings = []
    if not path.exists():
        return findings
    try:
        tree = ET.parse(path)
    except ET.ParseError as exc:
        print(f"[ERROR] cppcheck XML parse failed: {exc}")
        return findings
    root = tree.getroot()
    for err in root.iter("error"):
        severity = err.get("severity", "")
        if severity not in GATED_SEVERITIES:
            continue
        check_id = err.get("id", "unknown")
        msg = normalize_msg(err.get("msg", ""))
        locations = list(err.findall("location"))
        if locations:
            loc = locations[0]
        elif err.get("file"):
            loc = err
        else:
            continue
        file_rel = normalize_path(loc.get("file", ""))
        if not file_rel:
            continue
        try:
            line_no = int(loc.get("line", "0") or 0)
        except ValueError:
            line_no = 0
        findings.append({
            "file": file_rel,
            "line": line_no,
            "col": 0,
            "severity": severity,
            "check": f"cppcheck:{check_id}",
            "message": msg,
        })
    return findings


def finding_key(f):
    return (f.get("file", ""), f.get("check", ""), f.get("severity", ""), normalize_msg(f.get("message", "")))


def load_baseline(path: Path):
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data.get("findings", [])
    except Exception as exc:
        print(f"[ERROR] baseline {path} load failed: {exc}")
        return []


def emit_error(msg: str) -> None:
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::error title=New static analysis finding::{msg}")
    else:
        print(f"[NEW] {msg}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tool", choices=["clang-tidy", "cppcheck"], required=True)
    ap.add_argument("--input", required=True)
    ap.add_argument("--baseline", required=True)
    ap.add_argument("--update-baseline", action="store_true")
    args = ap.parse_args()

    input_path = Path(args.input)
    baseline_path = Path(args.baseline)

    if args.tool == "clang-tidy":
        findings = parse_clang_tidy(input_path)
    else:
        findings = parse_cppcheck(input_path)

    if args.update_baseline:
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "tool": args.tool,
            "schema_version": 1,
            "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "findings": sorted(
                findings,
                key=lambda f: (f.get("file", ""), f.get("line", 0), f.get("check", ""), f.get("message", "")),
            ),
        }
        baseline_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"[OK] Updated baseline {baseline_path} ({len(findings)} findings)")
        return 0

    baseline = load_baseline(baseline_path)
    baseline_counter = collections.Counter(finding_key(f) for f in baseline)
    current_counter = collections.Counter(finding_key(f) for f in findings)

    new_findings = []
    for f in findings:
        key = finding_key(f)
        if current_counter[key] > baseline_counter.get(key, 0):
            new_findings.append(f)
            # 同一 key 多次出现时按超出 baseline 的数量拦截
            current_counter[key] -= 1

    if new_findings:
        for f in new_findings[:50]:
            emit_error(f"{f['file']}:{f['line']}: {f['severity']}: {f['message']} [{f['check']}]")
        print(f"[FAIL] {len(new_findings)} new {args.tool} serious finding(s) outside baseline "
              f"(baseline={len(baseline)}, current={len(findings)})")
        return 1

    print(f"[OK] {args.tool}: no new serious findings (baseline={len(baseline)}, current={len(findings)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
