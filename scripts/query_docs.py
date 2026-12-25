#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
查询 docs/api_index.json 中的 C ABI 函数签名索引。
用法：
  python scripts/query_docs.py sym_db_open
  python scripts/query_docs.py --prefix sym_col_
  python scripts/query_docs.py --list
"""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
INDEX = ROOT / "docs" / "api_index.json"


def main() -> int:
    parser = argparse.ArgumentParser(description="Query SymphonySQLite C API index")
    parser.add_argument("pattern", nargs="?", help="substring or exact function name")
    parser.add_argument("--prefix", help="filter by name prefix")
    parser.add_argument("--list", action="store_true", help="list all functions")
    args = parser.parse_args()

    if not INDEX.exists():
        print(f"API index not found: {INDEX}; run scripts/gen_api_docs.py first", file=sys.stderr)
        return 1

    data = json.loads(INDEX.read_text(encoding="utf-8"))
    functions = data.get("functions", [])

    if args.pattern:
        functions = [f for f in functions if args.pattern in f.get("name", "")]
    if args.prefix:
        functions = [f for f in functions if f.get("name", "").startswith(args.prefix)]

    for f in functions:
        print(f"{f.get('name', '')}  ->  {f.get('file', '')}")
    print(f"Total: {len(functions)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
