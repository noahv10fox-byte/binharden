"""Command-line interface for binharden."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .analysis import analyze_binary
from .elf import ELFError, parse_elf
from .report import render_text, report_to_dict


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="binharden",
        description="Check compiled ELF protections and print build recommendations.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("file", help="compiled ELF binary to inspect")
    parser.add_argument("--json", action="store_true", help="emit the report as JSON")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit with code 1 when fewer than five protections are enabled",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    path = Path(args.file)
    try:
        data = path.read_bytes()
    except OSError as exc:
        print(f"error: cannot read {path}: {exc.strerror or exc}", file=sys.stderr)
        return 1
    try:
        image = parse_elf(data)
        result = analyze_binary(image)
    except ELFError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(report_to_dict(str(path), image, result), indent=2))
    else:
        print(render_text(str(path), image, result))
    if args.strict and result.score < result.max_score:
        return 1
    return 0
