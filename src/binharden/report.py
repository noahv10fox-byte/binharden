"""JSON and human-readable reports for binharden."""

from __future__ import annotations

from typing import Any

from .analysis import HardenReport
from .elf import ELFImage

TYPE_NAMES = {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
MACHINE_NAMES = {3: "x86", 40: "ARM", 62: "x86-64", 183: "AArch64", 243: "RISC-V"}


def _format_info(image: ELFImage) -> dict[str, str]:
    header = image.header
    return {
        "class": f"ELF{header.bits}",
        "endian": header.endian,
        "type": TYPE_NAMES.get(header.type, f"UNKNOWN-0x{header.type:x}"),
        "machine": MACHINE_NAMES.get(header.machine, f"UNKNOWN-0x{header.machine:x}"),
    }


def report_to_dict(path: str, image: ELFImage, result: HardenReport) -> dict[str, Any]:
    return {
        "file": path,
        "format": _format_info(image),
        "protections": {
            "relro": result.relro,
            "pie": result.pie,
            "pie_kind": result.pie_kind,
            "nx": result.nx,
            "canary": result.canary,
            "fortify": result.fortify,
            "ibt": result.ibt,
            "shstk": result.shstk,
        },
        "fortified_functions": list(result.fortified_functions),
        "textrel": result.textrel,
        "score": result.score,
        "max_score": result.max_score,
        "recommendations": list(result.recommendations),
    }


def render_text(path: str, image: ELFImage, result: HardenReport) -> str:
    info = _format_info(image)
    lines = [
        f"file: {path}",
        f"format: {info['class']} {info['endian']}-endian {info['machine']} ({info['type']})",
        "protections:",
        f"  relro: {result.relro}",
        f"  pie: {result.pie} ({result.pie_kind})",
        f"  nx: {result.nx}",
        f"  canary: {result.canary}",
        f"  fortify: {result.fortify}",
        f"  ibt: {result.ibt}",
        f"  shstk: {result.shstk}",
        f"  textrel: {'yes' if result.textrel else 'no'}",
        "fortified_functions: "
        + (", ".join(result.fortified_functions) if result.fortified_functions else "none"),
        f"score: {result.score}/{result.max_score}",
        "recommendations:",
    ]
    lines.extend(f"  - {item}" for item in result.recommendations)
    return "\n".join(lines)
