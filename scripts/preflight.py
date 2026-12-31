#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SymphonySQLite local pre-commit / pre-push gate (plans/20, BS-004).

No bypass switches are provided. Pre-push is intentionally bounded to ~55s:
incremental build of test_main + smoke/affected tests (never aggregate slow test).
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOTAL_BUDGET_SECONDS = 55.0

VERSION_SENSITIVE = {
    "CMakeLists.txt",
    "version.h.in",
    "version.rc.in",
    "Doxyfile",
    "README.md",
    "README.en.md",
    "CHANGELOG.md",
    "docs/api_index.json",
}

BLOCKED_DIR_RE = re.compile(
    r"^(build(?:[^/]*)?|cmake-build-[^/]*|test_output[^/]*|coverage|artifacts|out|Testing)(/|$)"
)
BLOCKED_SUFFIXES = {
    ".log", ".tmp", ".bak", ".gcda", ".gcno", ".gcov", ".profraw", ".profdata",
    ".swp", ".swo", ".orig", ".rej", ".pkey", ".key", ".pem", ".p12", ".pfx",
    ".jks", ".keystore", ".env",
}
BLOCKED_BASENAMES = {".DS_Store", "Thumbs.db", "nul", ".env"}
PRIVATE_KEY_HEADER_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----([\s\S]{0,16384}?)-----END [A-Z0-9 ]*PRIVATE KEY-----"
)


def git_bytes(args):
    return subprocess.run(["git"] + args, cwd=str(ROOT), capture_output=True)


def git_text(args):
    proc = subprocess.run(["git"] + args, cwd=str(ROOT), capture_output=True, text=True,
                          encoding="utf-8", errors="replace")
    return proc


def decode_names(raw):
    return [n for n in raw.decode("utf-8", errors="surrogateescape").split("\0") if n]


def staged_files():
    return decode_names(git_bytes(["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"]).stdout)


def path_blocked(path):
    norm = path.replace("\\", "/")
    if norm.startswith("./"):
        norm = norm[2:]
    if BLOCKED_DIR_RE.match(norm):
        return "build/temp directory"
    base = norm.rsplit("/", 1)[-1]
    if base in BLOCKED_BASENAMES or base.startswith(".env"):
        return "temporary/sensitive file"
    if norm.lower().endswith(tuple(BLOCKED_SUFFIXES)):
        return "temporary/sensitive/.key/.pem file"
    if base.startswith("id_rsa") or base.startswith("id_ed25519"):
        return "private key file"
    return None


def check_staged_content_for_private_key(paths):
    bad = []
    for rel in paths:
        norm = rel.replace("\\", "/")
        if norm.startswith("3rdparty/") or norm.startswith("docs/") or norm.endswith((".md", ".txt")):
            continue
        proc = git_bytes(["show", ":" + rel])
        if proc.returncode != 0 or len(proc.stdout) > 2 * 1024 * 1024:
            continue
        if b"\x00" in proc.stdout:
            continue
        text = proc.stdout.decode("utf-8", errors="replace")
        for m in PRIVATE_KEY_BLOCK_RE.finditer(text):
            body = "".join(m.group(1).split())
            if len(body) >= 400:
                bad.append(rel)
                break
        if rel in bad:
            continue
        # Also block truncated private key material with an unusually long base64 body.
        for m in PRIVATE_KEY_HEADER_RE.finditer(text):
            tail = text[m.end():m.end() + 4096]
            if "-----END " in tail:
                continue
            body = "".join(tail.split())
            if len(body) >= 400:
                bad.append(rel)
                break
    return bad


def run_cmd(cmd, timeout):
    try:
        return subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        return None
    except OSError as exc:
        print(f"[preflight] cannot run {cmd[0]}: {exc}", file=sys.stderr)
        return None


def pre_commit():
    files = staged_files()
    errors = []
    for rel in files:
        reason = path_blocked(rel)
        if reason:
            errors.append(f"blocked staged path ({reason}): {rel}")
    for rel in check_staged_content_for_private_key(files):
        errors.append(f"blocked staged private key material: {rel}")

    diff_check = run_cmd(["git", "-c", "core.whitespace=cr-at-eol", "diff", "--cached", "--check"], 10)
    if diff_check is None:
        errors.append("git diff --cached --check timed out")
    elif diff_check.returncode != 0:
        detail = (diff_check.stdout + diff_check.stderr).strip()
        errors.append("git diff --cached --check failed:\n" + detail)

    need_versions = any(
        rel in VERSION_SENSITIVE or rel.startswith("include/") for rel in files
    )
    if need_versions:
        proc = run_cmd([sys.executable, str(ROOT / "scripts" / "check_versions.py")], 20)
        if proc is None:
            errors.append("scripts/check_versions.py timed out")
        elif proc.returncode != 0:
            errors.append("scripts/check_versions.py failed:\n" + (proc.stdout + proc.stderr).strip())

    src_files = [rel for rel in files if rel.startswith("src/") and rel.endswith((".cpp", ".h", ".hpp", ".cc"))]
    if src_files:
        proc = run_cmd([sys.executable, str(ROOT / "scripts" / "check_raii.py")], 20)
        if proc is None:
            errors.append("scripts/check_raii.py timed out")
        elif proc.returncode != 0:
            errors.append("scripts/check_raii.py failed:\n" + (proc.stdout + proc.stderr).strip())

    if errors:
        for e in errors:
            print(f"[pre-commit] {e}", file=sys.stderr)
        print("[pre-commit] commit blocked; fix issues and retry (do not use --no-verify)", file=sys.stderr)
        return 1
    print(f"[pre-commit] OK ({len(files)} staged file(s))")
    return 0


def parse_push_changed_files():
    ranges = []
    stdin_is_tty = False
    try:
        stdin_is_tty = sys.stdin.isatty()
    except Exception:
        stdin_is_tty = True
    if not stdin_is_tty:
        data = sys.stdin.read()
        for line in data.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            local_ref, local_sha, _remote_ref, remote_sha = parts[:4]
            if re.fullmatch(r"0+", local_sha):
                continue
            base = None
            if not re.fullmatch(r"0+", remote_sha):
                if git_text(["cat-file", "-e", remote_sha + "^{commit}"]).returncode == 0:
                    base = remote_sha
            if base is None:
                if git_text(["cat-file", "-e", local_sha + "^{commit}"]).returncode == 0:
                    parent = git_text(["rev-parse", local_sha + "^"])
                    if parent.returncode == 0:
                        base = parent.stdout.strip()
            ranges.append((base, local_sha))

    if not ranges:
        head = git_text(["rev-parse", "HEAD"])
        if head.returncode == 0:
            sha = head.stdout.strip()
            parent = git_text(["rev-parse", sha + "^"])
            base = parent.stdout.strip() if parent.returncode == 0 else None
            ranges.append((base, sha))

    changed = set()
    for base, sha in ranges:
        if base:
            proc = git_bytes(["diff", "--name-only", base + ".." + sha])
        else:
            proc = git_bytes(["show", "--pretty=format:", "--name-only", sha])
        if proc.returncode == 0:
            changed.update(decode_names(proc.stdout.replace(b"\n", b"\0")))
    return ranges, sorted(changed)


def find_affected_groups(changed):
    full_triggers = []
    groups = set()
    for rel in changed:
        norm = rel.replace("\\", "/")
        if (norm == "CMakeLists.txt" or norm.startswith(("src/", "include/", "cmake/", "3rdparty/"))
                or norm in ("test/test_main.cpp", "test/test_common.h", "test/test_common.cpp",
                            "test/test_report.h", "test/test_smoke.cpp")
                or norm.startswith("test/internal/")):
            full_triggers.append(norm)
            continue
        m = re.match(r"^test/test_(\d+_[A-Za-z0-9_]+)\.cpp$", norm)
        if m:
            groups.add("test_" + m.group(1))
        elif norm == "test/test_col_crypto.c":
            groups.add("test_col_crypto")
    return full_triggers, sorted(groups)


def run_ctest(build_dir, config, extra_args, timeout):
    cmd = ["ctest", "--test-dir", str(build_dir)]
    if config:
        cmd += ["-C", config]
    cmd += ["-j4", "--output-on-failure"] + extra_args
    proc = run_cmd(cmd, timeout)
    if proc is None:
        print("[pre-push] ctest timed out (budget %.0fs)" % TOTAL_BUDGET_SECONDS, file=sys.stderr)
        return 1
    if proc.returncode != 0:
        output = (proc.stdout + proc.stderr).splitlines()
        print("\n".join(output[-120:]), file=sys.stderr)
        print("[pre-push] tests failed; see concise FAILURES above (repro: test_main --only <group>)",
              file=sys.stderr)
        return 1
    return 0


def pre_push():
    deadline = time.monotonic() + TOTAL_BUDGET_SECONDS
    ranges, changed = parse_push_changed_files()
    if not changed:
        print("[pre-push] warning: no changed files detected; running smoke only", file=sys.stderr)

    for base, sha in ranges:
        if base:
            chk = run_cmd(["git", "-c", "core.whitespace=cr-at-eol", "diff", "--check", base + ".." + sha], 10)
            if chk is None:
                print("[pre-push] git diff --check timed out", file=sys.stderr)
                return 1
            if chk.returncode != 0:
                print("[pre-push] git diff --check failed:", file=sys.stderr)
                print((chk.stdout + chk.stderr).strip(), file=sys.stderr)
                return 1

    build_dir_env = os.environ.get("SYMPHONY_BUILD_DIR", "build_test")
    build_dir = Path(build_dir_env)
    if not build_dir.is_absolute():
        build_dir = ROOT / build_dir
    cache = build_dir / "CMakeCache.txt"
    remaining = deadline - time.monotonic()
    if remaining <= 2:
        print("[pre-push] budget exhausted before build", file=sys.stderr)
        return 1
    if not cache.is_file():
        print(f"[pre-push] configuring {build_dir} (SYMPHONY_BUILD_DIR)", file=sys.stderr)
        cmd = ["cmake", "-S", str(ROOT), "-B", str(build_dir), "-DCMAKE_BUILD_TYPE=Release"]
        if shutil.which("ninja"):
            cmd[3:3] = ["-G", "Ninja"]
        proc = run_cmd(cmd, max(1.0, remaining))
        if proc is None or proc.returncode != 0:
            if proc is not None:
                print((proc.stdout + proc.stderr)[-4000:], file=sys.stderr)
            print("[pre-push] auto-configure failed or timed out; configure a build dir or set SYMPHONY_BUILD_DIR",
                  file=sys.stderr)
            return 1

    cache_text = cache.read_text(encoding="utf-8", errors="replace")
    gen_m = re.search(r"^CMAKE_GENERATOR:INTERNAL=(.+)$", cache_text, re.M)
    generator = gen_m.group(1) if gen_m else ""
    multi_config = ("Visual Studio" in generator or "Xcode" in generator or
                    bool(re.search(r"^CMAKE_CONFIGURATION_TYPES:STRING=.+$", cache_text, re.M)))
    config = (os.environ.get("SYMPHONY_BUILD_CONFIG") or "Release") if multi_config else None

    remaining = deadline - time.monotonic()
    if remaining <= 2:
        print("[pre-push] budget exhausted before build", file=sys.stderr)
        return 1
    print(f"[pre-push] building test_main in {build_dir}" + (f" ({config})" if config else ""))
    build_cmd = ["cmake", "--build", str(build_dir), "--target", "test_main", "-j4"]
    if config:
        build_cmd += ["--config", config]
    proc = run_cmd(build_cmd, max(1.0, remaining))
    if proc is None:
        print("[pre-push] incremental build timed out (budget %.0fs)" % TOTAL_BUDGET_SECONDS, file=sys.stderr)
        return 1
    if proc.returncode != 0:
        out = (proc.stdout + proc.stderr).splitlines()
        print("\n".join(out[-80:]), file=sys.stderr)
        print("[pre-push] build failed", file=sys.stderr)
        return 1

    full_triggers, affected = find_affected_groups(changed)
    remaining = deadline - time.monotonic()
    if remaining <= 2:
        print("[pre-push] budget exhausted before tests", file=sys.stderr)
        return 1

    if full_triggers:
        print("[pre-push] source/CMake/test-infra changed -> running all non-aggregate CTest tests")
        rc = run_ctest(build_dir, config, ["-E", "^SymphonySQLiteTests$"], max(1.0, remaining))
        if rc != 0:
            return rc
    else:
        rc = run_ctest(build_dir, config, ["-L", "smoke"], max(1.0, remaining))
        if rc != 0:
            return rc
        if affected:
            remaining = deadline - time.monotonic()
            if remaining <= 1:
                print("[pre-push] budget exhausted before affected groups", file=sys.stderr)
                return 1
            pattern = "^(" + "|".join(re.escape(g) for g in affected) + ")$"
            print(f"[pre-push] running affected test group(s): {', '.join(affected)}")
            rc = run_ctest(build_dir, config, ["-R", pattern], max(1.0, remaining))
            if rc != 0:
                return rc

    elapsed = TOTAL_BUDGET_SECONDS - (deadline - time.monotonic())
    print(f"[pre-push] OK ({len(changed)} changed file(s), {elapsed:.1f}s)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("pre-commit", "pre-push"), required=True)
    args = parser.parse_args()
    if args.mode == "pre-commit":
        return pre_commit()
    return pre_push()


if __name__ == "__main__":
    sys.exit(main())
