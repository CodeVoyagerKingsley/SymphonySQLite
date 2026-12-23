#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
生成 docs/api_index.json —— 基于 clang-extdef-mapping 提取 C ABI 签名
用法：python scripts/gen_api_docs.py
前置：cmake -B build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
"""

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
BUILD_DIR = ROOT / "build"
SRC_FILE = ROOT / "src" / "SymphonySQLite.cpp"
OUT_JSON = ROOT / "docs" / "api_index.json"

# clang-extdef-mapping 输出行格式正则：
# <line>:c:@<kind>@<name> <file_path>
# kind: F=function, S=struct/class
LINE_RE = re.compile(r"^\d+:c:@([FS])@(.+?)\s+(.+)$")

# 过滤掉内部符号（以 # 结尾或包含 $@）
INTERNAL_PATTERNS = [
    r"#\*?\$@",      # 内部编码符号
    r"~.*#$",        # 析构函数
    r"#\*$",         # 内部标记
]

def is_internal(name: str) -> bool:
    for pat in INTERNAL_PATTERNS:
        if re.search(pat, name):
            return True
    return False

def main() -> int:
    if not (BUILD_DIR / "compile_commands.json").exists():
        print(f"[ERROR] Missing {BUILD_DIR}/compile_commands.json")
        print("   Run first: cmake -B build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON")
        return 1

    if not (ROOT / "src" / "SymphonySQLite.cpp").exists():
        print(f"[ERROR] Source file not found")
        return 1

    cmd = [
        "clang-extdef-mapping",
        "-p", str(ROOT / "build"),
        "--extra-arg=-I" + str(ROOT / "include"),
        str(ROOT / "src" / "SymphonySQLite.cpp")
    ]

    print(f"[INFO] Running clang-extdef-mapping...")
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"[ERROR] clang-extdef-mapping failed:")
        print(result.stderr)
        return 1

    # 解析文本输出
    functions = []
    structs = []
    for line in result.stdout.strip().split('\n'):
        line = line.strip()
        if not line:
            continue
        m = LINE_RE.match(line)
        if not m:
            continue
        kind, name, filepath = m.groups()
        if is_internal(name):
            continue
        if kind == 'F':
            functions.append({"name": name, "file": filepath})
        elif kind == 'S':
            structs.append({"name": name, "file": filepath})

    OUT_JSON = ROOT / "docs" / "api_index.json"
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)

    output = {
        "functions": sorted(functions, key=lambda x: x["name"]),
        "structs": sorted(structs, key=lambda x: x["name"])
    }

    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT_JSON, 'w', encoding='utf-8') as f:
        json.dump(output, f, indent=2, ensure_ascii=False)

    print(f"[OK] Generated {OUT_JSON}")
    print(f"       Functions: {len(functions)}, Structs: {len(structs)}")
    return 0

if __name__ == "__main__":
    import subprocess
    import re
    sys.exit(main())
