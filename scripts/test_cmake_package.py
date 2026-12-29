#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Consumer smoke test for an installed SymphonySQLite CMake package.

Creates a tiny standalone consumer project that uses
`find_package(SymphonySQLite CONFIG REQUIRED)` and links
`SymphonySQLite::SymphonySQLite`, then builds and runs it against an
installed prefix produced by `cmake --install`.

Shared packages must configure without finding OpenSSL/Threads (the consumer
target does not propagate those private dependencies). Static packages rely on
SymphonySQLiteConfig.cmake to call find_dependency(OpenSSL/Threads).
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path


def read_project_version(repo_root: Path) -> str:
    cmake = (repo_root / "CMakeLists.txt").read_text(encoding="utf-8", errors="replace")
    match = re.search(
        r"project\s*\(\s*SymphonySQLite\s+VERSION\s+([0-9]+\.[0-9]+\.[0-9]+)",
        cmake,
    )
    if not match:
        raise RuntimeError("cannot parse project version from CMakeLists.txt")
    return match.group(1)


CONSUMER_CMAKE = """cmake_minimum_required(VERSION 3.20)
project(SymphonySQLiteConsumer C CXX)

find_package(SymphonySQLite @PROJECT_VERSION@ CONFIG REQUIRED)
if(NOT TARGET SymphonySQLite::SymphonySQLite)
    message(FATAL_ERROR "SymphonySQLite::SymphonySQLite target is missing")
endif()

add_executable(symphony_consumer main.c)
# main.c verifies the C-compatible public header; the C++ linker brings in
# the C++ runtime required by the static archive on MinGW/GCC.
set_target_properties(symphony_consumer PROPERTIES LINKER_LANGUAGE CXX)
target_link_libraries(symphony_consumer PRIVATE SymphonySQLite::SymphonySQLite)
"""

CONSUMER_MAIN = r"""#include "SymphonySQLite.h"
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *version = sym_version();
    if (!version || !version[0]) return 3;
    if (argc >= 3 && strcmp(version, argv[2]) != 0) return 4;

    SymphonyDB *db = NULL;
    const char *key = "0123456789abcdef0123456789abcdef";
    if (sym_db_open(argv[1], key, 32, &db) != SYM_OK || !db) return 5;
    if (sym_db_exec(db, "CREATE TABLE IF NOT EXISTS consumer_t (id INTEGER PRIMARY KEY, v TEXT)") != SYM_OK) {
        sym_db_close(db);
        return 6;
    }
    if (sym_db_exec(db, "INSERT INTO consumer_t(v) VALUES('ok')") != SYM_OK) {
        sym_db_close(db);
        return 7;
    }
    if (sym_db_close(db) != SYM_OK) return 8;
    printf("consumer version=%s\n", version);
    return 0;
}
"""


def run(cmd, *, cwd=None, env=None, timeout=120):
    print("[consumer] " + " ".join(str(c) for c in cmd), flush=True)
    result = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=timeout,
    )
    if result.stdout:
        print(result.stdout, end="" if result.stdout.endswith("\n") else "\n")
    if result.stderr:
        print(result.stderr, file=sys.stderr, end="" if result.stderr.endswith("\n") else "\n")
    if result.returncode != 0:
        raise RuntimeError(f"command failed with exit code {result.returncode}: {cmd}")
    return result


def find_consumer_executable(build_dir: Path, build_config: str) -> Path:
    names = {"symphony_consumer", "symphony_consumer.exe"}
    candidates = []
    for path in build_dir.rglob("*"):
        if path.is_file() and path.name in names and "CMakeFiles" not in path.parts:
            candidates.append(path)
    if not candidates:
        raise RuntimeError(f"consumer executable not found under {build_dir}")
    for path in candidates:
        if build_config.lower() in [part.lower() for part in path.parts]:
            return path
    return sorted(candidates)[0]


def parse_defines(items):
    result = []
    for item in items:
        if "=" not in item:
            raise ValueError(f"--define expects KEY=VALUE, got: {item}")
        result.append(item)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", required=True, help="Installed package prefix")
    parser.add_argument("--build-dir", required=True, help="Scratch directory for consumer build")
    parser.add_argument("--mode", choices=("shared", "static"), default="shared")
    parser.add_argument("--generator", default="", help="CMake generator (optional)")
    parser.add_argument("--architecture", default="", help="CMake -A architecture (optional)")
    parser.add_argument("--config", default="Release", help="Build configuration (default Release)")
    parser.add_argument("--expected-version", default="", help="Expected package version")
    parser.add_argument("--parallel", type=int, default=4)
    parser.add_argument("--define", action="append", default=[], metavar="KEY=VALUE")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    version = args.expected_version or read_project_version(repo_root)
    prefix = Path(args.prefix).resolve()
    build_root = Path(args.build_dir).resolve()
    if not prefix.is_dir():
        raise RuntimeError(f"package prefix does not exist: {prefix}")

    src_dir = build_root / "src"
    cmake_build_dir = build_root / "build"
    for path in (src_dir, cmake_build_dir):
        if path.exists():
            shutil.rmtree(path)
    src_dir.mkdir(parents=True, exist_ok=True)
    (src_dir / "CMakeLists.txt").write_text(
        CONSUMER_CMAKE.replace("@PROJECT_VERSION@", version), encoding="utf-8"
    )
    (src_dir / "main.c").write_text(CONSUMER_MAIN, encoding="utf-8")

    configure_cmd = [
        "cmake",
        "-S",
        str(src_dir),
        "-B",
        str(cmake_build_dir),
        f"-DCMAKE_PREFIX_PATH={prefix}",
        f"-DCMAKE_BUILD_TYPE={args.config}",
    ]
    if args.generator:
        configure_cmd += ["-G", args.generator]
    if args.architecture:
        configure_cmd += ["-A", args.architecture]
    if args.mode == "shared":
        # Prove the shared package config does not require OpenSSL/Threads.
        configure_cmd += [
            "-DCMAKE_DISABLE_FIND_PACKAGE_OpenSSL=TRUE",
            "-DCMAKE_DISABLE_FIND_PACKAGE_Threads=TRUE",
        ]
    configure_cmd += [f"-D{item}" for item in parse_defines(args.define)]
    run(configure_cmd, timeout=120)

    build_cmd = [
        "cmake",
        "--build",
        str(cmake_build_dir),
        "--config",
        args.config,
        "--parallel",
        str(max(1, args.parallel)),
    ]
    run(build_cmd, timeout=300)

    exe = find_consumer_executable(cmake_build_dir, args.config)
    env = os.environ.copy()
    runtime_dirs = [prefix / "bin", prefix / "lib", prefix / "lib64"]
    runtime_path = os.pathsep.join(str(p) for p in runtime_dirs if p.is_dir())
    if os.name == "nt":
        env["PATH"] = runtime_path + os.pathsep + env.get("PATH", "")
    else:
        old_ld = env.get("LD_LIBRARY_PATH", "")
        env["LD_LIBRARY_PATH"] = runtime_path + (os.pathsep + old_ld if old_ld else "")
        old_path = env.get("PATH", "")
        env["PATH"] = runtime_path + (os.pathsep + old_path if old_path else "")
    db_path = build_root / "consumer_runtime.db"
    for suffix in ("", "-wal", "-shm", ".sym", ".key"):
        try:
            Path(str(db_path) + suffix).unlink()
        except FileNotFoundError:
            pass
    run([str(exe), str(db_path), version], env=env, timeout=60)

    print(
        f"[consumer] PASS mode={args.mode} version={version} prefix={prefix}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"[consumer] ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
