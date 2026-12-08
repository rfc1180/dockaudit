"""CLI entrypoint for dockaudit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .core import audit_paths, format_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dockaudit",
        description="Fast offline static security and best-practice linter for Dockerfile and docker-compose files.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        default=[Path(".")],
        help="Dockerfile, docker-compose.yml, or directory to scan (default: current directory)",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output machine-readable JSON")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 on any finding (default exits 1 on HIGH severity findings)",
    )
    parser.add_argument(
        "--ignore-rule",
        action="append",
        default=[],
        metavar="RULE_ID",
        help="Ignore a specific rule ID (repeatable, e.g. --ignore-rule DA006)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    for path in args.paths:
        if not path.exists():
            print(f"dockaudit: path not found: {path}", file=sys.stderr)
            return 2

    report = audit_paths(args.paths, ignore_rules=args.ignore_rule)

    if args.as_json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(format_report(report))

    if args.strict and report.findings:
        return 1
    if report.high_count > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
