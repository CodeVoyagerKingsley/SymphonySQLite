#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Summarize SymphonySQLite test logs/JUnit for CI annotations and GITHUB_STEP_SUMMARY.

Parses structured test_main output (=== SUMMARY === / === FAILURES (N) ===), CTest JUnit XML,
and sanitizer/harness markers. Never relies on grepping arbitrary long logs for failure keywords.
"""
import argparse
import os
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ENTRY_RE = re.compile(r"^\[(\d+)\] group=(.*?) file=(.*):(\d+)$")
SANITIZER_HINTS = (
    "ERROR: AddressSanitizer",
    "ERROR: LeakSanitizer",
    "UndefinedBehaviorSanitizer",
    "runtime error:",
    "SUMMARY: AddressSanitizer",
    "SUMMARY: UndefinedBehaviorSanitizer",
    "Subprocess aborted",
    "[HARNESS] SIGNAL=",
    "Test timeout",
    "SEGFAULT",
)


def read_text(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def truncate(text, limit=400):
    text = (text or "").replace("\r", " ").replace("\n", " ").strip()
    if len(text) <= limit:
        return text
    return text[:limit - 32] + f"... [len={len(text)}]"


def parse_junit(path):
    out = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0, "passed": 0, "details": []}
    try:
        root = ET.parse(path).getroot()
    except Exception as exc:
        out["error"] = str(exc)
        return out

    suites = [el for el in root.iter() if el.tag.split("}")[-1] == "testsuite"]
    if not suites and root.tag.split("}")[-1] == "testsuite":
        suites = [root]
    for suite in suites:
        for attr, key in (("tests", "tests"), ("failures", "failures"), ("errors", "errors"), ("skipped", "skipped")):
            try:
                out[key] += int(suite.get(attr, "0") or 0)
            except ValueError:
                pass

    testcases = [el for el in root.iter() if el.tag.split("}")[-1] == "testcase"]
    if not suites and testcases:
        out["tests"] = len(testcases)
    for tc in testcases:
        name = tc.get("name", "<unnamed>")
        children = {child.tag.split("}")[-1]: child for child in list(tc)}
        if "failure" in children or "error" in children:
            node = children.get("failure") or children.get("error")
            msg = node.get("message", "") if node is not None else ""
            body = (node.text or "") if node is not None else ""
            out["details"].append({
                "group": name,
                "file": "junit.xml",
                "line": 0,
                "message": truncate(msg or body or "JUnit failure"),
                "context": "",
                "repro": f"ctest -R ^{name}$ --output-on-failure",
                "full_log": str(path),
            })
        elif "skipped" in children or tc.get("status") in ("notrun", "disabled"):
            pass
    out["passed"] = max(0, out["tests"] - out["failures"] - out["errors"] - out["skipped"])
    return out


def parse_log(path):
    text = read_text(path)
    result = {
        "summary": None,
        "failures": [],
        "sanitizer": [],
        "skipped": [],
        "signals": [],
    }
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.strip() == "=== SUMMARY ===":
            block = {"groups": "", "assertions": "", "time": ""}
            j = i + 1
            while j < len(lines) and lines[j].strip() and not lines[j].startswith("===") and not lines[j].startswith("---"):
                s = lines[j].strip()
                if s.startswith("Groups:"):
                    block["groups"] = s
                elif s.startswith("Assertions:"):
                    block["assertions"] = s
                elif s.startswith("Time:"):
                    block["time"] = s
                j += 1
            result["summary"] = block
            i = j
            continue
        if line.startswith("=== FAILURES ("):
            i += 1
            current = None
            while i < len(lines) and not lines[i].startswith("==="):
                l = lines[i]
                m = ENTRY_RE.match(l)
                if m:
                    if current:
                        result["failures"].append(current)
                    current = {
                        "group": m.group(2),
                        "file": m.group(3),
                        "line": int(m.group(4)),
                        "message": "",
                        "context": "",
                        "expected": "",
                        "actual": "",
                        "repro": "",
                        "full_log": str(path),
                    }
                elif current is not None and l.startswith("    "):
                    s = l.strip()
                    if s.startswith("message="):
                        current["message"] = s[len("message="):]
                    elif s.startswith("context="):
                        current["context"] = s[len("context="):]
                    elif s.startswith("expected="):
                        em = re.match(r"expected=(.*?)(?: actual=(.*))?$", s)
                        if em:
                            current["expected"] = em.group(1)
                            current["actual"] = em.group(2) or ""
                    elif s.startswith("repro="):
                        current["repro"] = s[len("repro="):]
                    elif s.startswith("full_log="):
                        current["full_log"] = s[len("full_log="):]
                i += 1
            if current:
                result["failures"].append(current)
            continue
        if line.startswith("[SKIP]"):
            result["skipped"].append(truncate(line, 300))
        if any(hint in line for hint in SANITIZER_HINTS):
            note = truncate(line, 300)
            if note not in result["sanitizer"]:
                result["sanitizer"].append(note)
        i += 1
    return result


def escape_annotation(text):
    return (text or "").replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", default="CI")
    parser.add_argument("--log", action="append", default=[])
    parser.add_argument("--junit", action="append", default=[])
    args = parser.parse_args()

    junit_results = []
    for path in args.junit:
        if Path(path).is_file():
            junit_results.append((path, parse_junit(path)))

    log_results = []
    for path in args.log:
        if Path(path).is_file():
            log_results.append((path, parse_log(path)))

    failures = []
    seen = set()
    for path, res in log_results:
        for f in res["failures"]:
            key = (f.get("group"), f.get("file"), f.get("line"), f.get("message"))
            if key not in seen:
                seen.add(key)
                failures.append(f)
    for _, jr in junit_results:
        for f in jr["details"]:
            key = (f["group"], f["file"], f["line"], f["message"])
            if key not in seen:
                seen.add(key)
                failures.append(f)

    sanitizer = []
    for _, res in log_results:
        for item in res["sanitizer"]:
            if item not in sanitizer:
                sanitizer.append(item)

    md = [f"## Test summary — {args.label}"]
    if junit_results:
        md.append("")
        md.append("| JUnit | Tests | Passed | Failed | Errors | Skipped |")
        md.append("|---|---:|---:|---:|---:|---:|")
        for path, jr in junit_results:
            md.append(f"| `{path}` | {jr['tests']} | {jr['passed']} | {jr['failures']} | {jr['errors']} | {jr['skipped']} |")
            if jr.get("error"):
                md.append(f"- JUnit parse warning: `{truncate(jr['error'], 200)}`")
    if log_results:
        md.append("")
        for path, res in log_results:
            s = res["summary"]
            if s:
                md.append(f"- `{path}`: {s.get('groups', '')}; {s.get('assertions', '')}; {s.get('time', '')}")
            else:
                md.append(f"- `{path}`: no structured `=== SUMMARY ===` block found")
    if not junit_results and not log_results:
        md.append("")
        md.append("- No test log or JUnit file found (build may have failed before tests).")

    if failures:
        md.append("")
        md.append(f"### Failures ({len(failures)})")
        for idx, f in enumerate(failures[:25], 1):
            loc = f"{f.get('file')}:{f.get('line')}"
            md.append(f"{idx}. `{f.get('group')}` `{loc}` — {truncate(f.get('message'), 300)}")
            if f.get("context"):
                md.append(f"   - context: {truncate(f.get('context'), 300)}")
            if f.get("expected") or f.get("actual"):
                md.append(f"   - expected: {truncate(f.get('expected'), 200)}; actual: {truncate(f.get('actual'), 200)}")
            if f.get("repro"):
                md.append(f"   - repro: `{f.get('repro')}`")
            md.append(f"   - full_log: `{f.get('full_log')}`")
        if len(failures) > 25:
            md.append(f"- ... {len(failures) - 25} more failure(s), see artifacts")
    if sanitizer:
        md.append("")
        md.append(f"### Sanitizer / harness notes ({len(sanitizer)})")
        for note in sanitizer[:15]:
            md.append(f"- `{note}`")
    if any(res["skipped"] for _, res in log_results):
        md.append("")
        md.append("### Skipped markers")
        for path, res in log_results:
            for item in res["skipped"][:10]:
                md.append(f"- `{path}`: `{item}`")

    summary_text = "\n".join(md) + "\n"
    sys.stdout.write(summary_text)

    step_summary = os.environ.get("GITHUB_STEP_SUMMARY", "")
    if step_summary:
        try:
            with open(step_summary, "a", encoding="utf-8") as fh:
                fh.write(summary_text + "\n")
        except OSError as exc:
            print(f"ci_test_summary: cannot append step summary: {exc}", file=sys.stderr)

    if os.environ.get("GITHUB_ACTIONS") == "true":
        for idx, f in enumerate(failures[:20], 1):
            title = escape_annotation(f"Test failure ({f.get('group', 'unknown')}) #{idx}")
            msg = escape_annotation(
                f"{f.get('file')}:{f.get('line')} {f.get('message')} "
                f"context={f.get('context', '')} "
                f"expected={f.get('expected', '')} actual={f.get('actual', '')} "
                f"repro={f.get('repro', '')} log={f.get('full_log', '')}"
            )
            print(f"::error title={title}::{msg}")
        for note in sanitizer[:15]:
            print(f"::error title=Sanitizer/test harness::" + escape_annotation(note))
    return 0


if __name__ == "__main__":
    sys.exit(main())
