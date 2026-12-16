"""Protection checks and build recommendations for compiled ELF binaries."""

from __future__ import annotations

from dataclasses import dataclass

from .elf import (
    ET_DYN,
    ET_EXEC,
    PF_X,
    PT_GNU_RELRO,
    PT_GNU_STACK,
    SHT_DYNSYM,
    SHT_SYMTAB,
    ELFImage,
)


@dataclass(frozen=True)
class HardenReport:
    relro: str
    pie: str
    nx: str
    canary: str
    fortify: str
    fortified_functions: tuple[str, ...]
    score: int
    max_score: int
    recommendations: tuple[str, ...]


def _is_fortified(name: str) -> bool:
    return name.startswith("__") and name.endswith("_chk")


def analyze_binary(image: ELFImage) -> HardenReport:
    """Check RELRO, PIE, NX, canary and FORTIFY and produce recommendations."""

    has_relro = any(segment.type == PT_GNU_RELRO for segment in image.segments)
    relro = ("full" if image.dynamic.bind_now else "partial") if has_relro else "none"

    if image.header.type == ET_DYN:
        pie = "yes"
    elif image.header.type == ET_EXEC:
        pie = "no"
    else:
        pie = "unknown"

    stack_segments = [segment for segment in image.segments if segment.type == PT_GNU_STACK]
    if not stack_segments:
        nx = "unknown"
    elif any(segment.flags & PF_X for segment in stack_segments):
        nx = "no"
    else:
        nx = "yes"

    has_symbol_tables = any(section.type in (SHT_SYMTAB, SHT_DYNSYM) for section in image.sections)
    if has_symbol_tables:
        canary = (
            "yes" if any(symbol.name == "__stack_chk_fail" for symbol in image.symbols) else "no"
        )
        fortified = tuple(
            sorted({symbol.name for symbol in image.symbols if _is_fortified(symbol.name)})
        )
        fortify = "yes" if fortified else "no"
    else:
        canary = "unknown"
        fortified = ()
        fortify = "unknown"

    score = sum(
        (
            relro == "full",
            pie == "yes",
            nx == "yes",
            canary == "yes",
            fortify == "yes",
        )
    )

    recommendations: list[str] = []
    if relro != "full":
        recommendations.append("Build and link with -Wl,-z,relro,-z,now for full RELRO.")
    if pie != "yes":
        recommendations.append("Rebuild or link as PIE with -fPIE -pie.")
    if nx != "yes":
        recommendations.append("Link with -Wl,-z,noexecstack to require a non-executable stack.")
    if canary != "yes":
        recommendations.append("Rebuild with -fstack-protector-strong (or -fstack-protector-all).")
    if fortify != "yes":
        recommendations.append(
            "Build with -O2 -D_FORTIFY_SOURCE=3 so fortified libc calls are linked."
        )
    if not recommendations:
        recommendations.append(
            "All five checked protections are enabled; no build changes required."
        )

    return HardenReport(
        relro=relro,
        pie=pie,
        nx=nx,
        canary=canary,
        fortify=fortify,
        fortified_functions=fortified,
        score=score,
        max_score=5,
        recommendations=tuple(recommendations),
    )
