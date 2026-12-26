#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""按 compile_commands.json 运行 clang-tidy。

用法：
  python scripts/run_clang_tidy.py --build-dir build --output clang-tidy.log --all
  python scripts/run_clang_tidy.py --build-dir build --output clang-tidy.log --changed-from <git-ref>
可选：
  --prefixes src,test,tools   限制 --all 时的仓库相对路径前缀
  --append                    追加到输出文件而不是覆盖
  --clang-tidy <path>         指定 clang-tidy 可执行文件
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CPP_SUFFIXES = (".c", ".cc", ".cpp", ".cxx")
HEADER_SUFFIXES = (".h", ".hh", ".hpp")


def normalize_rel(path_str: str) -> str:
    p = path_str.replace("\\", "/")
    root = str(ROOT).replace("\\", "/").rstrip("/") + "/"
    if p.startswith(root):
        p = p[len(root):]
    return p


def load_compile_commands(build_dir: Path):
    db = build_dir / "compile_commands.json"
    if not db.exists():
        print(f"[ERROR] compile_commands.json not found: {db}", file=sys.stderr)
        return None
    try:
        entries = json.loads(db.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"[ERROR] failed to parse {db}: {exc}", file=sys.stderr)
        return None
    by_rel = {}
    for entry in entries:
        file_abs = entry.get("file", "")
        rel = normalize_rel(file_abs)
        if not rel or rel.startswith("3rdparty/"):
            continue
        if not rel.endswith(CPP_SUFFIXES):
            continue
        if rel not in by_rel:
            by_rel[rel] = entry
    return by_rel


def header_including_source(header_rel: str, by_rel):
    base = Path(header_rel).name
    include_re = re.compile(r'#\s*include\s*[<"]' + re.escape(base) + r'[>"]')
    candidates = sorted(
        rel for rel in by_rel
        if (ROOT / rel).is_file() and include_re.search(
            (ROOT / rel).read_text(encoding="utf-8", errors="replace")
        )
    )
    if not candidates:
        return None
    # 优先同目录源文件，其次按路径稳定排序取第一个
    same_dir = str(Path(header_rel).parent).replace("\\", "/")
    for rel in candidates:
        if str(Path(rel).parent).replace("\\", "/") == same_dir:
            return rel
    return candidates[0]


def collect_files(args, by_rel):
    selected = set()
    changed_headers = []
    if args.changed_from:
        proc = subprocess.run(
            ["git", "diff", "--name-only", f"{args.changed_from}...HEAD"],
            cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            encoding="utf-8", errors="replace",
        )
        if proc.returncode != 0:
            print(f"[ERROR] git diff failed: {proc.stderr.strip()}", file=sys.stderr)
            return None
        for rel in proc.stdout.splitlines():
            rel = rel.replace("\\", "/").strip()
            if not rel or rel.startswith("3rdparty/"):
                continue
            if not rel.startswith(("src/", "include/", "test/", "tools/")):
                continue
            if rel.endswith(CPP_SUFFIXES) and rel in by_rel:
                selected.add(rel)
            elif rel.endswith(HEADER_SUFFIXES):
                changed_headers.append(rel)
        for rel in changed_headers:
            source_rel = header_including_source(rel, by_rel)
            if source_rel:
                selected.add(source_rel)
            else:
                print(f"[INFO] no compile_commands source includes changed header {rel}; skipping")
    else:
        prefixes = tuple(p.strip() for p in args.prefixes.split(",") if p.strip())
        for rel in sorted(by_rel):
            if rel.startswith(prefixes):
                selected.add(rel)
    return sorted(selected)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--build-dir", default="build")
    ap.add_argument("--output", required=True)
    ap.add_argument("--changed-from")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--prefixes", default="src,test,tools")
    ap.add_argument("--append", action="store_true")
    ap.add_argument("--clang-tidy", default="clang-tidy")
    args = ap.parse_args()

    build_dir = (ROOT / args.build_dir).resolve()
    by_rel = load_compile_commands(build_dir)
    if by_rel is None:
        return 1
    files = collect_files(args, by_rel)
    if files is None:
        return 1
    if not files:
        print("[INFO] no C/C++ files selected for clang-tidy")
        if not args.append:
            Path(args.output).write_text("", encoding="utf-8")
        return 0

    config_path = ROOT / ".clang-tidy"
    mode = "a" if args.append else "w"
    print(f"[INFO] running clang-tidy on {len(files)} file(s) -> {args.output}")
    with open(args.output, mode, encoding="utf-8", errors="replace") as out:
        for rel in files:
            entry = by_rel[rel]
            cmd = [
                args.clang_tidy,
                "-p", str(build_dir),
                f"--config-file={config_path}",
                entry["file"],
            ]
            print(f"[INFO] clang-tidy {rel}")
            proc = subprocess.run(
                cmd, cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, encoding="utf-8", errors="replace",
            )
            out.write(proc.stdout)
            if proc.stdout and not proc.stdout.endswith("\n"):
                out.write("\n")
            if proc.returncode != 0:
                print(f"[ERROR] clang-tidy failed for {rel} (rc={proc.returncode})", file=sys.stderr)
                for line in proc.stdout.splitlines()[:20]:
                    print("  " + line, file=sys.stderr)
                return proc.returncode or 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
