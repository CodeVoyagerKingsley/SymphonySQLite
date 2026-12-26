#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""只对 staged 的 C/C++ 文件执行 clang-format 的极简 pre-commit 辅助脚本。

由 .githooks/pre-commit 调用：
  - 只处理已暂存（ACMR）且路径以 .c/.cc/.cpp/.h/.hpp 结尾的文件
  - 排除 3rdparty/ 与 build*/ 目录
  - clang-format 缺失时仅告警并跳过（不阻塞提交）
  - 直接格式化暂存区 blob 并 update-index，保留工作区未暂存修改
  - 不编译、不运行测试、不执行静态分析
"""
import os
import shutil
import subprocess
import sys

ALLOWED_SUFFIXES = (".c", ".cc", ".cpp", ".h", ".hpp")
EXCLUDED_PREFIXES = ("3rdparty/", "build/", "build_test/", "build_clean/")


def git(args, input_bytes=None, check=True):
    return subprocess.run(
        ["git"] + args,
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=check,
    )


def staged_files():
    proc = git(["diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR"])
    names = [n for n in proc.stdout.decode("utf-8", errors="surrogateescape").split("\0") if n]
    result = []
    for name in names:
        if name.startswith(EXCLUDED_PREFIXES):
            continue
        if not name.endswith(ALLOWED_SUFFIXES):
            continue
        result.append(name)
    return result


def main() -> int:
    clang_format = shutil.which("clang-format")
    if not clang_format:
        print("[pre-commit] warning: clang-format not found; skipping formatting", file=sys.stderr)
        return 0

    files = staged_files()
    if not files:
        return 0

    repo_root = git(["rev-parse", "--show-toplevel"]).stdout.decode("utf-8").strip()
    changed = 0
    for rel in files:
        try:
            old_blob = git(["show", f":{rel}"]).stdout
        except subprocess.CalledProcessError:
            continue
        proc = subprocess.run(
            [clang_format, "--style=file", "--assume-filename=" + rel],
            input=old_blob,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if proc.returncode != 0:
            print(
                f"[pre-commit] warning: clang-format failed for {rel}; leaving unchanged",
                file=sys.stderr,
            )
            continue
        new_blob = proc.stdout
        if new_blob == old_blob:
            continue

        # 解析 index 中的 mode（100644/100755）并写回新 blob
        ls = git(["ls-files", "-s", "--", rel]).stdout.decode("utf-8", errors="replace").strip()
        mode = ls.split()[0] if ls else "100644"
        sha = git(["hash-object", "-w", "--stdin"], input_bytes=new_blob).stdout.decode("ascii").strip()
        git(["update-index", "--cacheinfo", f"{mode},{sha},{rel}"])

        # 如果工作区文件与旧暂存内容一致，则同步更新工作区；否则保留未暂存修改
        # 优先使用当前目录拼接（Hook 在仓库根运行；Windows Git Bash 的 toplevel 可能是 /tmp 风格路径）
        work_path = os.path.join(os.getcwd(), rel)
        if not os.path.isfile(work_path):
            work_path = os.path.join(repo_root, rel)
        if os.path.isfile(work_path):
            with open(work_path, "rb") as fh:
                if fh.read() == old_blob:
                    with open(work_path, "wb") as fh:
                        fh.write(new_blob)
        changed += 1
        print(f"[pre-commit] formatted {rel}")

    if changed:
        print(f"[pre-commit] formatted {changed} staged C/C++ file(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
