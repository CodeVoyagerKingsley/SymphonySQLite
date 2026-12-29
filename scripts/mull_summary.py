#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Summarize Mull mutation reports/logs (plans/20): killed/survived/not_covered/timeout/score."""
import argparse
import json
import os
import re
import sys
from pathlib import Path

STATUS_MAP = {
    "killed": "killed",
    "survived": "survived",
    "notcovered": "not_covered",
    "not_covered": "not_covered",
    "not covered": "not_covered",
    "nocoverage": "not_covered",
    "no_coverage": "not_covered",
    "uncovered": "not_covered",
    "timeout": "timeout",
    "timedout": "timeout",
    "timed_out": "timeout",
}


def normalize_status(value):
    if not isinstance(value, str):
        return None
    key = re.sub(r"\s+", " ", value.strip().lower())
    return STATUS_MAP.get(key) or STATUS_MAP.get(key.replace(" ", ""))


def walk_json(obj, counts):
    if isinstance(obj, dict):
        if isinstance(obj.get("status"), str):
            norm = normalize_status(obj["status"])
            if norm:
                counts[norm] += 1
                return
        for value in obj.values():
            walk_json(value, counts)
    elif isinstance(obj, list):
        for item in obj:
            walk_json(item, counts)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report-dir", default="mutation-report")
    parser.add_argument("--log", default="mull.log")
    args = parser.parse_args()

    counts = {"killed": 0, "survived": 0, "not_covered": 0, "timeout": 0}
    report_dir = Path(args.report_dir)
    if report_dir.is_dir():
        for path in sorted(report_dir.rglob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                continue
            walk_json(data, counts)

    total_from_json = sum(counts.values())
    if total_from_json == 0 and Path(args.log).is_file():
        text = Path(args.log).read_text(encoding="utf-8", errors="replace")
        for line in text.splitlines():
            m = re.search(r'(?i)(?:status\s*[=:]\s*["\']?|"status"\s*:\s*")([A-Za-z _-]+)', line)
            if not m:
                continue
            norm = normalize_status(m.group(1).strip("\"',} "))
            if norm:
                counts[norm] += 1

    total = sum(counts.values())
    denominator = counts["killed"] + counts["survived"] + counts["not_covered"] + counts["timeout"]
    score = (100.0 * counts["killed"] / denominator) if denominator > 0 else 0.0
    line = (
        f"Mull mutation summary: killed={counts['killed']} survived={counts['survived']} "
        f"not_covered={counts['not_covered']} timeout={counts['timeout']} "
        f"total={total} score={score:.1f}%"
    )
    print(line)
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY", "")
    if step_summary:
        try:
            with open(step_summary, "a", encoding="utf-8") as fh:
                fh.write("\n## Mull mutation summary\n\n")
                fh.write(f"- killed: {counts['killed']}\n")
                fh.write(f"- survived: {counts['survived']}\n")
                fh.write(f"- not_covered: {counts['not_covered']}\n")
                fh.write(f"- timeout: {counts['timeout']}\n")
                fh.write(f"- total: {total}\n")
                fh.write(f"- score: {score:.1f}% (killed / (killed+survived+not_covered+timeout))\n")
        except OSError as exc:
            print(f"mull_summary: cannot append step summary: {exc}", file=sys.stderr)
    if total == 0:
        print("mull_summary: no mutation statuses found in report dir/log (see artifact)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
