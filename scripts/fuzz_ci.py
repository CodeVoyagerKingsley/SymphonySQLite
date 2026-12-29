#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Nightly libFuzzer orchestration and deduplicated crash issue creation.

Subcommands:
  run    Run each fuzz target with a shared time budget, persist corpus and
         crash artifacts, write a JSON report and GitHub step summary.
  issues Create deduplicated GitHub issues from a fuzz report.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

DEFAULT_TARGETS = (
    "fuzz_sidecar_open",
    "fuzz_query_params",
    "fuzz_migration_config",
    "fuzz_col_ciphertext",
)
MARKER_PREFIX = "symphony-fuzz-key:"


def find_executable(build_dir: Path, target: str) -> Path:
    candidates = []
    for name in (target, target + ".exe"):
        for path in build_dir.rglob(name):
            if path.is_file() and "CMakeFiles" not in path.parts:
                candidates.append(path)
    if not candidates:
        raise RuntimeError(f"fuzz executable not found under {build_dir}: {target}")
    return sorted(candidates)[0]


def normalize_log_for_hash(text: str) -> str:
    lines = []
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line:
            continue
        if (
            "ERROR: AddressSanitizer" in line
            or "SUMMARY: AddressSanitizer" in line
            or "runtime error:" in line
            or re.match(r"^\s*#\d+\s+", line)
            or "libFuzzer:" in line
            or "deadly signal" in line
        ):
            normalized = re.sub(r"==\d+==", "==PID==", line)
            normalized = re.sub(r"0x[0-9a-fA-F]+", "0xADDR", normalized)
            normalized = re.sub(r"\(pid=\d+\)", "(pid=PID)", normalized)
            normalized = re.sub(r"\s+", " ", normalized).strip()
            lines.append(normalized)
    if not lines:
        return "no-structured-stack"
    # Keep the first error/top frames only so line-number-only drift is bounded.
    return "\n".join(lines[:40])


def stack_hash_from_log(log_path: Path) -> str:
    try:
        text = log_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    normalized = normalize_log_for_hash(text)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]


def tail_text(path: Path, max_lines: int = 80, max_chars: int = 6000) -> str:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return "(log unavailable)"
    text = "\n".join(lines[-max_lines:])
    if len(text) > max_chars:
        text = text[-max_chars:]
    return text


def append_step_summary(lines) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    try:
        with open(summary_path, "a", encoding="utf-8") as fh:
            for line in lines:
                fh.write(line + "\n")
    except OSError as exc:
        print(f"[fuzz] warning: cannot write GITHUB_STEP_SUMMARY: {exc}", file=sys.stderr)


def cmd_run(args) -> int:
    build_dir = Path(args.build_dir).resolve()
    corpus_root = Path(args.corpus_root).resolve()
    seed_dir = Path(args.seed_dir).resolve()
    artifact_dir = Path(args.artifact_dir).resolve()
    log_dir = Path(args.log_dir).resolve()
    report_path = Path(args.report).resolve() if args.report else artifact_dir / "fuzz-report.json"
    targets = list(args.targets)
    if not targets:
        raise RuntimeError("no fuzz targets specified")

    for path in (artifact_dir, log_dir):
        if path.exists():
            shutil.rmtree(path)
        path.mkdir(parents=True, exist_ok=True)
    corpus_root.mkdir(parents=True, exist_ok=True)

    per_target_budget = max(1, int(args.budget_seconds) // len(targets))
    results = []
    failures = []
    start_all = time.time()
    for target in targets:
        target_corpus = corpus_root / target
        target_seed = seed_dir / target
        target_corpus.mkdir(parents=True, exist_ok=True)
        if target_seed.is_dir():
            shutil.copytree(target_seed, target_corpus, dirs_exist_ok=True)
        target_artifacts = artifact_dir / target
        target_artifacts.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / f"{target}.log"
        exe = find_executable(build_dir, target)
        artifact_prefix = str(target_artifacts) + os.sep
        cmd = [
            str(exe),
            f"-max_total_time={per_target_budget}",
            "-timeout=10",
            "-rss_limit_mb=2048",
            "-print_final_stats=1",
            f"-artifact_prefix={artifact_prefix}",
            str(target_corpus),
        ]
        print(f"[fuzz] running {target} for {per_target_budget}s: {' '.join(cmd)}", flush=True)
        timed_out = False
        start = time.time()
        with open(log_path, "w", encoding="utf-8", errors="replace") as log_fh:
            proc = subprocess.Popen(
                cmd,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                cwd=str(Path.cwd()),
                text=True,
            )
            try:
                returncode = proc.wait(timeout=per_target_budget + 90)
            except subprocess.TimeoutExpired:
                timed_out = True
                proc.kill()
                proc.wait(timeout=30)
                returncode = proc.returncode if proc.returncode is not None else -9
        elapsed = round(time.time() - start, 2)
        artifact_files = sorted(
            str(p.relative_to(artifact_dir)).replace("\\", "/")
            for p in target_artifacts.rglob("*")
            if p.is_file()
        )
        failed = bool(timed_out or returncode != 0 or artifact_files)
        stack_hash = stack_hash_from_log(log_path) if failed else ""
        entry = {
            "target": target,
            "command": cmd,
            "returncode": returncode,
            "timed_out": timed_out,
            "elapsed_seconds": elapsed,
            "budget_seconds": per_target_budget,
            "artifacts": artifact_files,
            "stack_hash": stack_hash,
            "log": str(log_path),
            "status": "fail" if failed else "pass",
        }
        if failed:
            entry["dedup_key"] = make_dedup_key(target, stack_hash, args.commit or "")
            failures.append(entry)
        results.append(entry)
        print(
            f"[fuzz] {target}: {'FAIL' if failed else 'PASS'} rc={returncode} "
            f"elapsed={elapsed}s artifacts={len(artifact_files)} stack={stack_hash or '-'}",
            flush=True,
        )

    report = {
        "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "commit": args.commit or os.environ.get("GITHUB_SHA", ""),
        "budget_seconds": int(args.budget_seconds),
        "per_target_seconds": per_target_budget,
        "targets": results,
        "failures": failures,
        "total_elapsed_seconds": round(time.time() - start_all, 2),
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    summary = [
        "## Fuzz summary",
        f"- Budget: {args.budget_seconds}s total ({per_target_budget}s per target)",
        f"- Commit: `{report['commit'] or 'local'}`",
        "",
        "| Target | Result | Return | Time | Artifacts |",
        "|---|---|---:|---:|---:|",
    ]
    for entry in results:
        summary.append(
            f"| `{entry['target']}` | {entry['status']} | {entry['returncode']} | "
            f"{entry['elapsed_seconds']}s | {len(entry['artifacts'])} |"
        )
    if failures:
        summary.append("")
        summary.append("Failure details in `fuzz-artifacts` and `fuzz-logs` artifacts.")
    append_step_summary(summary)
    print(
        f"[fuzz] summary: targets={len(results)} passed={len(results) - len(failures)} "
        f"failed={len(failures)} report={report_path}",
        flush=True,
    )
    return 1 if failures else 0


def make_dedup_key(target: str, stack_hash: str, commit: str) -> str:
    raw = f"{target}|{stack_hash}|{commit}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:24]


def build_issue_body(entry, commit: str, report_dir: Path) -> str:
    target = entry["target"]
    stack_hash = entry.get("stack_hash", "")
    key = entry.get("dedup_key") or make_dedup_key(target, stack_hash, commit)
    log_path = Path(entry.get("log", ""))
    excerpt = tail_text(log_path)
    artifacts = entry.get("artifacts") or []
    artifact_list = "\n".join(f"- `{name}`" for name in artifacts) or "- (none recorded)"
    return (
        "## SymphonySQLite fuzz failure\n\n"
        f"- **Target**: `{target}`\n"
        f"- **Commit**: `{commit or 'unknown'}`\n"
        f"- **Stack hash**: `{stack_hash or 'unknown'}`\n"
        f"- **Dedup key**: `{key}`\n"
        f"- **Return code**: `{entry.get('returncode')}` (timed_out={entry.get('timed_out')})\n"
        f"- **Log**: `{entry.get('log')}`\n\n"
        "### Crash artifacts\n\n"
        f"{artifact_list}\n\n"
        "### Reproducer\n\n"
        "```bash\n"
        "cmake -S . -B build-fuzz -G Ninja -DCMAKE_BUILD_TYPE=Debug \\\n"
        "  -DBUILD_FUZZERS=ON -DBUILD_TESTS=OFF -DBUILD_KEYGEN=OFF\n"
        "cmake --build build-fuzz -j4\n"
        "for f in corpus/fuzz_*/crash-*; do \"build-fuzz/bin/<target>\" \"$f\"; done\n"
        "```\n\n"
        "### Log tail\n\n"
        "```text\n"
        f"{excerpt}\n"
        "```\n\n"
        f"<!-- {MARKER_PREFIX} {key} -->\n"
    )


def find_existing_issue(gh: str, repo: str, key: str):
    marker = f"<!-- {MARKER_PREFIX} {key} -->"
    cmd = [
        gh,
        "issue",
        "list",
        "--state",
        "all",
        "--limit",
        "50",
        "--search",
        f"{key} in:body",
        "--json",
        "number,title,body,url",
    ]
    if repo:
        cmd += ["--repo", repo]
    result = subprocess.run(cmd, text=True, capture_output=True, timeout=60)
    if result.returncode != 0:
        raise RuntimeError(f"gh issue list failed: {result.stderr.strip() or result.stdout.strip()}")
    try:
        issues = json.loads(result.stdout or "[]")
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"gh issue list returned invalid JSON: {exc}") from exc
    for issue in issues:
        body = issue.get("body") or ""
        if marker in body or key in body:
            return issue
    return None


def cmd_issues(args) -> int:
    report_path = Path(args.report).resolve()
    report = json.loads(report_path.read_text(encoding="utf-8"))
    failures = report.get("failures") or []
    if not failures:
        print("[fuzz-issues] no failures in report; nothing to do")
        return 0
    commit = args.commit or report.get("commit") or os.environ.get("GITHUB_SHA", "")
    repo = args.repo or os.environ.get("GITHUB_REPOSITORY", "")
    artifact_dir = Path(args.artifact_dir).resolve() if args.artifact_dir else report_path.parent
    issue_dir = artifact_dir / "issues"
    issue_dir.mkdir(parents=True, exist_ok=True)
    seen = set()
    created = 0
    existing = 0
    for entry in failures:
        target = entry.get("target", "unknown")
        stack_hash = entry.get("stack_hash", "")
        key = entry.get("dedup_key") or make_dedup_key(target, stack_hash, commit)
        entry["dedup_key"] = key
        if key in seen:
            print(f"[fuzz-issues] duplicate within report skipped: {target} key={key}")
            continue
        seen.add(key)
        body = build_issue_body(entry, commit, report_path.parent)
        body_file = issue_dir / f"fuzz-issue-{target}-{key}.md"
        body_file.write_text(body, encoding="utf-8")
        if args.dry_run:
            print(f"[fuzz-issues] dry-run would create issue for {target} key={key} body={body_file}")
            continue
        found = find_existing_issue(args.gh, repo, key)
        if found:
            existing += 1
            print(
                f"[fuzz-issues] existing issue #{found.get('number')} "
                f"for {target} key={key}: {found.get('url', '')}"
            )
            continue
        title = f"[Fuzz] {target} failure @ {commit[:8] if commit else 'unknown'} ({stack_hash[:8] or 'n/a'})"
        cmd = [args.gh, "issue", "create", "--title", title, "--body-file", str(body_file)]
        if repo:
            cmd += ["--repo", repo]
        result = subprocess.run(cmd, text=True, capture_output=True, timeout=60)
        if result.returncode != 0:
            raise RuntimeError(
                f"gh issue create failed for {target}: {result.stderr.strip() or result.stdout.strip()}"
            )
        created += 1
        print(f"[fuzz-issues] created issue for {target} key={key}: {result.stdout.strip()}")
    print(f"[fuzz-issues] done: created={created} existing={existing} total_failures={len(failures)}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    run_parser = sub.add_parser("run", help="run fuzz targets")
    run_parser.add_argument("--build-dir", default="build-fuzz")
    run_parser.add_argument("--corpus-root", default="corpus")
    run_parser.add_argument("--seed-dir", default="fuzz/corpus")
    run_parser.add_argument("--artifact-dir", default="artifacts/fuzz")
    run_parser.add_argument("--log-dir", default="fuzz-logs")
    run_parser.add_argument("--report", default="")
    run_parser.add_argument("--budget-seconds", type=int, default=1800)
    run_parser.add_argument("--targets", nargs="+", default=list(DEFAULT_TARGETS))
    run_parser.add_argument("--commit", default=os.environ.get("GITHUB_SHA", ""))
    run_parser.set_defaults(func=cmd_run)

    issue_parser = sub.add_parser("issues", help="create deduplicated issues")
    issue_parser.add_argument("--report", required=True)
    issue_parser.add_argument("--commit", default="")
    issue_parser.add_argument("--repo", default="")
    issue_parser.add_argument("--artifact-dir", default="")
    issue_parser.add_argument("--gh", default="gh")
    issue_parser.add_argument("--dry-run", action="store_true")
    issue_parser.set_defaults(func=cmd_issues)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"[fuzz] ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
