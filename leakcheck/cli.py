"""Command line entry point: leakcheck [paths] [options]."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .report import render_json, render_sarif, render_text
from .scanner import Allowlist, scan_path, scan_staged


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="leakcheck",
        description="Find secrets in a repository before they are pushed.",
    )
    parser.add_argument("paths", nargs="*", default=["."], help="files or directories (default: .)")
    parser.add_argument("--staged", action="store_true", help="scan only what is staged in git")
    parser.add_argument("--ignore-file", default=".leakcheck-ignore", help="allowlist file")
    parser.add_argument("--exclude", action="append", default=[], help="glob to skip, repeatable")
    parser.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    parser.add_argument("--max-file-bytes", type=int, default=2 * 1024 * 1024)
    parser.add_argument("--quiet", action="store_true", help="print findings without the summary")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    allowlist = Allowlist.load(Path(args.ignore_file))

    try:
        if args.staged:
            result = scan_staged(Path("."), allowlist)
        else:
            from .scanner import ScanResult

            combined = ScanResult([], 0, 0, 0)
            for raw in args.paths:
                path = Path(raw)
                if path.is_file():
                    # A single file: scan it through its parent so paths stay readable.
                    parent = path.parent if str(path.parent) else Path(".")
                    partial = scan_path(parent, allowlist, args.exclude, args.max_file_bytes)
                    partial.findings = [f for f in partial.findings if f.path == path.name]
                    combined.findings.extend(partial.findings)
                    combined.files_scanned += partial.files_scanned
                    combined.files_skipped += partial.files_skipped
                    combined.bytes_scanned += partial.bytes_scanned
                else:
                    partial = scan_path(path, allowlist, args.exclude, args.max_file_bytes)
                    combined.findings.extend(partial.findings)
                    combined.files_scanned += partial.files_scanned
                    combined.files_skipped += partial.files_skipped
                    combined.bytes_scanned += partial.bytes_scanned
            combined.findings.sort(key=lambda f: (f.path, f.line, f.rule_id))
            result = combined
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(render_json(result))
    elif args.format == "sarif":
        print(render_sarif(result))
    else:
        print(render_text(result, show_clean=not args.quiet))

    return 1 if result.high else 0


if __name__ == "__main__":
    raise SystemExit(main())
