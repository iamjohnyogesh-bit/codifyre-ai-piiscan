"""Command line entry point for piiscan."""

from __future__ import annotations

import argparse
import sys
from typing import Optional, Sequence

from . import __version__
from .patterns import DEFAULT_KINDS
from .report import build_html, render_json, render_markdown, render_text
from .scan import ScanError, scan_path

PROG = "piiscan"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Find personal data in text files and report it masked, never in full.",
        epilog="Example: piiscan examples --format text",
    )
    parser.add_argument("--version", action="version", version=f"{PROG} {__version__}")
    parser.add_argument("path", nargs="?", default=".", help="file or directory to scan (default: .)")
    parser.add_argument("--type", action="append", default=None, metavar="KIND",
                        help=f"only look for these: {', '.join(DEFAULT_KINDS)} (repeatable)")
    parser.add_argument("--ext", action="append", default=None, metavar="EXT",
                        help="only scan these extensions (repeatable, default: common text types)")
    parser.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                        help="skip paths matching this glob (repeatable)")
    parser.add_argument("--max-bytes", type=int, default=2_000_000, metavar="N",
                        help="skip files larger than this (default 2000000)")
    parser.add_argument("--format", choices=("text", "json", "markdown"), default="text",
                        help="report format on stdout (default text)")
    parser.add_argument("--html", dest="html_path", default=None, metavar="FILE",
                        help="also write a single-file HTML dashboard")
    parser.add_argument("--limit", type=int, default=0, metavar="N",
                        help="findings shown in text output (default 0 = all)")
    parser.add_argument("--fail-on-findings", action="store_true",
                        help="exit 1 when anything is found, for CI")
    parser.add_argument("--quiet", action="store_true", help="print nothing on success")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(sys.argv[1:] if argv is None else argv))

    if args.limit < 0:
        print("error: --limit cannot be negative", file=sys.stderr)
        return 2
    if args.max_bytes <= 0:
        print("error: --max-bytes must be positive", file=sys.stderr)
        return 2

    try:
        result = scan_path(
            args.path,
            kinds=args.type,
            extensions=args.ext,
            exclude=args.exclude,
            max_bytes=args.max_bytes,
        )
    except (ScanError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not args.quiet:
        if args.format == "json":
            print(render_json(result))
        elif args.format == "markdown":
            print(render_markdown(result))
        else:
            print(render_text(result, limit=args.limit))

    if args.html_path:
        try:
            with open(args.html_path, "w", encoding="utf-8") as handle:
                handle.write(build_html(result))
        except OSError as exc:
            print(f"error: cannot write {args.html_path}: {exc}", file=sys.stderr)
            return 2
        print(f"wrote {args.html_path}", file=sys.stderr)

    if args.fail_on_findings and result.total_findings:
        return 1
    return 0
