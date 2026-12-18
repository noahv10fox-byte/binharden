"""Protection checks and build recommendations for compiled ELF binaries."""

from __future__ import annotations

from dataclasses import dataclass

from .elf import (
    DF_1_PIE,
    ET_DYN,
    ET_EXEC,
    PF_X,
    PT_GNU_RELRO,
    PT_GNU_STACK,
    PT_INTERP,
    SHT_DYNSYM,
    SHT_SYMTAB,
    ELFImage,
)

CANARY_SYMBOLS = frozenset({"__stack_chk_fail", "__stack_chk_fail_local", "__stack_chk_guard"})


@dataclass(frozen=True)
class HardenReport:
    relro: str
    pie: str
    pie_kind: str
    nx: str
    canary: str
    fortify: str
    fortified_functions: tuple[str, ...]
    textrel: bool
    ibt: str
    shstk: str
    score: int
    max_score: int
    recommendations: tuple[str, ...]


def _is_fortified(name: str) -> bool:
    return name.endswith("_chk") and not name.startswith("__stack_chk")


def analyze_binary(image: ELFImage) -> HardenReport:
    """Check RELRO, PIE, NX, canary and FORTIFY and produce recommendations."""

    has_relro = any(segment.type == PT_GNU_RELRO for segment in image.segments)
    relro = ("full" if image.dynamic.bind_now else "partial") if has_relro else "none"

    if image.header.type == ET_DYN:
        pie = "yes"
        has_interp = any(segment.type == PT_INTERP for segment in image.segments)
        pie_kind = "pie" if has_interp or image.dynamic.flags_1 & DF_1_PIE else "shared"
    elif image.header.type == ET_EXEC:
        pie = "no"
        pie_kind = "exec"
    else:
        pie = "unknown"
        pie_kind = "other"

    stack_segments = [segment for segment in image.segments if segment.type == PT_GNU_STACK]
    if not stack_segments:
        nx = "unknown"
    elif any(segment.flags & PF_X for segment in stack_segments):
        nx = "no"
    else:
        nx = "yes"

    has_symbol_tables = any(section.type in (SHT_SYMTAB, SHT_DYNSYM) for section in image.sections)
    if has_symbol_tables:
        canary = "yes" if any(symbol.name in CANARY_SYMBOLS for symbol in image.symbols) else "no"
        fortified = tuple(
            sorted({symbol.name for symbol in image.symbols if _is_fortified(symbol.name)})
        )
        fortify = "yes" if fortified else "no"
    else:
        canary = "unknown"
        fortified = ()
        fortify = "unknown"

    props = dict(image.gnu_properties)
    x86 = image.header.machine in (3, 62)
    has_props = bool(image.gnu_properties)
    feature_word = props.get(0xC0000002 if x86 else 0xC0000000, 0)
    ibt = ("yes" if feature_word & 0x1 else "no") if has_props else "unknown"
    shstk = ("yes" if feature_word & 0x2 else "no") if has_props else "unknown"

    textrel = image.dynamic.textrel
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
    if has_props and (ibt != "yes" or shstk != "yes"):
        recommendations.append(
            "Build with -fcf-protection and link with -Wl,-z,ibt,-z,shstk so the "
            "GNU property note advertises IBT and SHSTK."
        )
    if textrel:
        recommendations.append(
            "Rebuild with -fPIC and avoid text relocations (DT_TEXTREL is present)."
        )
    if not recommendations:
        recommendations.append(
            "All five checked protections are enabled; no build changes required."
        )

    return HardenReport(
        relro=relro,
        pie=pie,
        pie_kind=pie_kind,
        nx=nx,
        canary=canary,
        fortify=fortify,
        fortified_functions=fortified,
        textrel=textrel,
        ibt=ibt,
        shstk=shstk,
        score=score,
        max_score=5,
        recommendations=tuple(recommendations),
    )
