"""Command-line interface for binharden."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .analysis import HardenReport, analyze_binary
from .elf import ELFError, parse_elf
from .report import report_to_dict


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="binharden",
        description="Check compiled ELF protections and print build recommendations.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "paths",
        nargs="+",
        metavar="path",
        help="compiled ELF binary, directory to scan, or - for stdin",
    )
    parser.add_argument("--json", action="store_true", help="emit the report as JSON")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit with code 1 when any binary scores below 5/5",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=None,
        metavar="N",
        help="exit with code 1 when any binary scores below N (0-5)",
    )
    return parser


def _collect_files(
    paths: Sequence[str],
) -> tuple[list[tuple[str, Path | None]], list[str]]:
    inputs: list[tuple[str, Path | None]] = []
    errors: list[str] = []
    for raw in paths:
        if raw == "-":
            inputs.append(("-", None))
            continue
        path = Path(raw)
        if path.is_dir():
            found: list[Path] = []
            for item in sorted(path.rglob("*")):
                if not item.is_file() or item.is_symlink():
                    continue
                try:
                    with item.open("rb") as handle:
                        if handle.read(4) != b"\x7fELF":
                            continue
                except OSError:
                    continue
                found.append(item)
            if not found:
                errors.append(f"error: directory {raw} contains no ELF files")
            for item in found:
                inputs.append((str(item), item))
        elif path.is_file():
            inputs.append((raw, path))
        else:
            errors.append(f"error: cannot read {raw}: no such file or directory")
    return inputs, errors


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.min_score is not None and not 0 <= args.min_score <= 5:
        parser.error("--min-score must be between 0 and 5")

    inputs, errors = _collect_files(args.paths)
    had_error = bool(errors)
    for message in errors:
        print(message, file=sys.stderr)

    single = len(args.paths) == 1 and (args.paths[0] == "-" or Path(args.paths[0]).is_file())
    results: list[tuple[str, dict[str, object]]] = []
    scores: list[int] = []
    for label, path in inputs:
        if path is None:
            buffer = getattr(sys.stdin, "buffer", None)
            data = buffer.read() if buffer is not None else sys.stdin.read().encode()
        else:
            try:
                data = path.read_bytes()
            except OSError as exc:
                print(f"error: cannot read {label}: {exc.strerror or exc}", file=sys.stderr)
                had_error = True
                continue
        try:
            image = parse_elf(data)
            result: HardenReport = analyze_binary(image)
            report = report_to_dict(label, image, result)
        except ELFError as exc:
            message = f"error: {exc}" if single else f"error: {label}: {exc}"
            print(message, file=sys.stderr)
            had_error = True
            continue
        results.append((label, report))
        scores.append(result.score)

    if args.json:
        if single and len(results) == 1:
            print(json.dumps(results[0][1], indent=2))
        else:
            payload = {
                "file_count": len(results),
                "score_total": sum(scores),
                "max_score_total": 5 * len(results),
                "files": [report for _, report in results],
            }
            print(json.dumps(payload, indent=2))
    elif single and len(results) == 1:
        print(_render_dict(results[0][1]))
    else:
        for index, (_label, report) in enumerate(results):
            if index:
                print()
            print(f"== {report['file']}")
            print(_render_dict(report))
        print()
        print(f"total files: {len(results)}, score total: {sum(scores)}/{5 * len(results)}")

    threshold = 5 if args.strict else args.min_score
    if had_error:
        return 1
    if threshold is not None and any(score < threshold for score in scores):
        return 1
    return 0


def _render_dict(report: dict[str, object]) -> str:
    protections = report["protections"]
    fmt = report["format"]
    assert isinstance(protections, dict)
    assert isinstance(fmt, dict)
    fortified = report["fortified_functions"]
    recommendations = report["recommendations"]
    assert isinstance(fortified, list)
    assert isinstance(recommendations, list)
    lines = [
        f"file: {report['file']}",
        f"format: {fmt['class']} {fmt['endian']}-endian {fmt['machine']} ({fmt['type']})",
        "protections:",
        f"  relro: {protections['relro']}",
        f"  pie: {protections['pie']} ({protections['pie_kind']})",
        f"  nx: {protections['nx']}",
        f"  canary: {protections['canary']}",
        f"  fortify: {protections['fortify']}",
        f"  textrel: {'yes' if report['textrel'] else 'no'}",
        "fortified_functions: " + (", ".join(str(name) for name in fortified) or "none"),
        f"score: {report['score']}/{report['max_score']}",
        "recommendations:",
    ]
    lines.extend(f"  - {item}" for item in recommendations)
    return "\n".join(lines)
