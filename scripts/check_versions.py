#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SymphonySQLite 版本一致性校验。

以 CMakeLists.txt 的 project(VERSION x.y.z) 作为唯一真相源，校验：
  - version.h.in / version.rc.in 使用 @PROJECT_VERSION@ 占位（不硬编码版本）
  - Doxyfile PROJECT_NUMBER
  - README.md / README.en.md 当前版本文案
  - CHANGELOG.md 最新正式版本标题
  - test_17_version.cpp 使用 CMake 注入的 SYMPHONY_EXPECTED_VERSION 断言
  - 公共头 include/SymphonySQLite.h 导出符号与 docs/api_index.json 一致（文件存在时）
"""
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def report_error(msg: str) -> None:
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::error title=Version consistency::{msg}")
    else:
        print(f"[ERROR] {msg}")


def extract_exported_symbols(header_text: str):
    pattern = re.compile(
        r"SYMPHONYSQLITE_EXPORT\s+[^;]*?\b(sym_[A-Za-z0-9_]+)\s*\(",
        re.S,
    )
    return sorted(set(pattern.findall(header_text)))


def main() -> int:
    cmake = (ROOT / "CMakeLists.txt").read_text(encoding="utf-8", errors="replace")
    m = re.search(r"project\s*\(\s*SymphonySQLite\s+VERSION\s+([0-9]+\.[0-9]+\.[0-9]+)", cmake)
    if not m:
        report_error("Cannot parse project(SymphonySQLite VERSION x.y.z) in CMakeLists.txt")
        return 1
    version = m.group(1)
    errors = []

    # SOVERSION 必须跟随 SemVer 主版本（plans/21）
    if not re.search(r"SOVERSION\s+\$\{PROJECT_VERSION_MAJOR\}", cmake):
        errors.append("CMakeLists.txt SOVERSION must track PROJECT_VERSION_MAJOR")

    # version.h.in / version.rc.in 不得硬编码版本号
    version_h = (ROOT / "version.h.in").read_text(encoding="utf-8", errors="replace")
    if "@PROJECT_VERSION@" not in version_h:
        errors.append("version.h.in does not use @PROJECT_VERSION@")
    version_rc = (ROOT / "version.rc.in").read_text(encoding="utf-8", errors="replace")
    if version_rc.count("@PROJECT_VERSION@") < 2:
        errors.append("version.rc.in does not use @PROJECT_VERSION@ for FileVersion/ProductVersion")

    # Doxyfile
    doxyfile = (ROOT / "Doxyfile").read_text(encoding="utf-8", errors="replace")
    dm = re.search(r"^PROJECT_NUMBER\s*=\s*([^\s#]+)", doxyfile, re.M)
    if not dm:
        errors.append("Doxyfile PROJECT_NUMBER not found")
    elif dm.group(1) != version:
        errors.append(f"Doxyfile PROJECT_NUMBER={dm.group(1)} != CMake VERSION {version}")

    # README 当前版本文案
    readme = (ROOT / "README.md").read_text(encoding="utf-8", errors="replace")
    rm = re.search(r"当前版本\s*v([0-9]+\.[0-9]+\.[0-9]+)", readme)
    if not rm:
        errors.append("README.md current version line not found")
    elif rm.group(1) != version:
        errors.append(f"README.md version={rm.group(1)} != {version}")
    readme_en = (ROOT / "README.en.md").read_text(encoding="utf-8", errors="replace")
    rem = re.search(r"Current version\s*v([0-9]+\.[0-9]+\.[0-9]+)", readme_en)
    if not rem:
        errors.append("README.en.md current version line not found")
    elif rem.group(1) != version:
        errors.append(f"README.en.md version={rem.group(1)} != {version}")

    # CHANGELOG 最新正式版本
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8", errors="replace")
    releases = re.findall(r"^##\s+\[([0-9]+\.[0-9]+\.[0-9]+)\]", changelog, re.M)
    if not releases:
        errors.append("CHANGELOG.md released version heading not found")
    elif releases[0] != version:
        errors.append(f"CHANGELOG.md latest release={releases[0]} != CMake VERSION {version}")

    # test_17 版本断言必须使用 CMake 注入的期望版本
    test17 = (ROOT / "test" / "test_17_version.cpp").read_text(encoding="utf-8", errors="replace")
    if "SYMPHONY_EXPECTED_VERSION" not in test17:
        errors.append("test/test_17_version.cpp does not assert SYMPHONY_EXPECTED_VERSION")
    if 'SYMPHONY_EXPECTED_VERSION="${PROJECT_VERSION}"' not in cmake:
        errors.append("CMakeLists.txt does not inject SYMPHONY_EXPECTED_VERSION from PROJECT_VERSION")

    # 公共头导出符号（SymphonySQLite.h 为唯一入口并包含 SymColCrypto.h）
    exported = set()
    for header_name in ("SymphonySQLite.h", "SymColCrypto.h"):
        header_path = ROOT / "include" / header_name
        if not header_path.exists():
            errors.append(f"Public header not found: include/{header_name}")
            continue
        header_text = header_path.read_text(encoding="utf-8", errors="replace")
        exported.update(extract_exported_symbols(header_text))
    exported = sorted(exported)
    if not exported:
        errors.append("No SYMPHONYSQLITE_EXPORT sym_* symbols found in public headers")

    # docs/api_index.json 为文档 job 生成产物（仓库内可能不存在）
    api_index_path = ROOT / "docs" / "api_index.json"
    api_index_checked = False
    if api_index_path.exists():
        try:
            api_index = json.loads(api_index_path.read_text(encoding="utf-8"))
            indexed = {
                item.get("name")
                for item in api_index.get("functions", [])
                if isinstance(item, dict) and item.get("name")
            }
            missing = [name for name in exported if name not in indexed]
            if missing:
                errors.append(
                    "docs/api_index.json missing exported header symbol(s): " + ", ".join(missing)
                )
            api_index_checked = True
        except Exception as exc:
            errors.append(f"docs/api_index.json parse failed: {exc}")
    else:
        print("[INFO] docs/api_index.json not present; skipping API index symbol check")

    if errors:
        for e in errors:
            report_error(e)
        return 1
    suffix = f", api_index={len(exported)} exported symbols" if api_index_checked else ""
    print(
        f"[OK] Version consistency: {version} "
        f"(CMake / version.h.in / version.rc.in / Doxyfile / README / CHANGELOG / test_17{suffix})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
