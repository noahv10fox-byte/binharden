from __future__ import annotations

import json
import struct

import pytest
from elfgen import build_elf

from binharden.analysis import analyze_binary
from binharden.cli import main
from binharden.elf import ELFError, parse_elf
from binharden.report import render_text, report_to_dict


def _shoff(data: bytes) -> int:
    return struct.unpack_from("<Q", data, 40)[0]


def _shentsize(data: bytes) -> int:
    return struct.unpack_from("<H", data, 58)[0]


def _patch_header(data: bytes, offset: int, fmt: str, value: int) -> bytes:
    buf = bytearray(data)
    struct.pack_into("<" + fmt, buf, offset, value)
    return bytes(buf)


def _patch_section(data: bytes, index: int, field: int, fmt: str, value: int) -> bytes:
    buf = bytearray(data)
    struct.pack_into("<" + fmt, buf, _shoff(data) + index * _shentsize(data) + field, value)
    return bytes(buf)


def test_full_hardening_with_fortify() -> None:
    data = build_elf(
        bind_now=True,
        imports=("puts", "__printf_chk", "__memcpy_chk", "__stack_chk_fail"),
    )
    result = analyze_binary(parse_elf(data))
    assert result.relro == "full"
    assert result.pie == "yes"
    assert result.nx == "yes"
    assert result.canary == "yes"
    assert result.fortify == "yes"
    assert result.fortified_functions == ("__memcpy_chk", "__printf_chk")
    assert result.score == 5
    assert result.max_score == 5
    assert result.recommendations == (
        "All five checked protections are enabled; no build changes required.",
    )


def test_partial_hardening_recommends_fortify() -> None:
    data = build_elf(bind_now=True, imports=("puts", "__stack_chk_fail"))
    result = analyze_binary(parse_elf(data))
    assert result.relro == "full"
    assert result.pie == "yes"
    assert result.nx == "yes"
    assert result.canary == "yes"
    assert result.fortify == "no"
    assert result.fortified_functions == ()
    assert result.score == 4
    assert len(result.recommendations) == 1
    assert "FORTIFY_SOURCE=3" in result.recommendations[0]


def test_weak_binary_recommendations() -> None:
    data = build_elf(
        e_type=2,
        relro=False,
        gnu_stack=False,
        bind_now=False,
        imports=("puts",),
    )
    result = analyze_binary(parse_elf(data))
    assert result.relro == "none"
    assert result.pie == "no"
    assert result.nx == "unknown"
    assert result.canary == "no"
    assert result.fortify == "no"
    assert result.score == 0
    joined = "\n".join(result.recommendations)
    assert "-Wl,-z,relro,-z,now" in joined
    assert "-fPIE -pie" in joined
    assert "-Wl,-z,noexecstack" in joined
    assert "-fstack-protector-strong" in joined
    assert "-D_FORTIFY_SOURCE=3" in joined


def test_executable_stack_and_partial_relro() -> None:
    data = build_elf(
        stack_exec=True,
        bind_now=False,
        imports=("puts", "__stack_chk_fail"),
    )
    result = analyze_binary(parse_elf(data))
    assert result.relro == "partial"
    assert result.nx == "no"
    assert result.canary == "yes"
    joined = "\n".join(result.recommendations)
    assert "-Wl,-z,relro,-z,now" in joined
    assert "-Wl,-z,noexecstack" in joined
    assert "-fstack-protector-strong" not in joined
    assert "FORTIFY_SOURCE=3" in joined


def test_shared_library_pie_not_recommended() -> None:
    data = build_elf(
        interp=False,
        pie_flag=False,
        bind_now=True,
        imports=("puts", "__stack_chk_fail"),
    )
    result = analyze_binary(parse_elf(data))
    assert result.pie == "yes"
    assert "-fPIE -pie" not in "\n".join(result.recommendations)


def test_sectionless_unknowns() -> None:
    data = build_elf(sectionless=True, bind_now=True, bind_now_kind="flags")
    result = analyze_binary(parse_elf(data))
    assert result.relro == "full"
    assert result.pie == "yes"
    assert result.nx == "yes"
    assert result.canary == "unknown"
    assert result.fortify == "unknown"
    assert result.fortified_functions == ()
    assert result.score == 3
    joined = "\n".join(result.recommendations)
    assert "fstack-protector-strong" in joined
    assert "FORTIFY_SOURCE=3" in joined
    assert "-Wl,-z,relro" not in joined


def test_32bit_big_endian_full() -> None:
    data = build_elf(
        bits=32,
        endian="big",
        machine=40,
        bind_now=True,
        bind_now_kind="flags",
        imports=("__printf_chk", "__stack_chk_fail", "puts"),
    )
    result = analyze_binary(parse_elf(data))
    assert result.score == 5
    assert result.fortified_functions == ("__printf_chk",)
    assert result.recommendations == (
        "All five checked protections are enabled; no build changes required.",
    )


def test_report_dict_and_text() -> None:
    data = build_elf(
        bind_now=True,
        imports=("puts", "__printf_chk", "__stack_chk_fail"),
    )
    image = parse_elf(data)
    result = analyze_binary(image)
    report = report_to_dict("sample", image, result)
    assert report["file"] == "sample"
    assert report["format"] == {
        "class": "ELF64",
        "endian": "little",
        "type": "DYN",
        "machine": "x86-64",
    }
    assert report["protections"]["fortify"] == "yes"
    assert report["fortified_functions"] == ["__printf_chk"]
    assert report["score"] == 5
    text = render_text("sample", image, result)
    assert "format: ELF64 little-endian x86-64 (DYN)" in text
    assert "fortified_functions: __printf_chk" in text
    assert "score: 5/5" in text
    assert "All five checked protections are enabled" in text

    weak = parse_elf(build_elf(e_type=2, relro=False, gnu_stack=False, imports=("puts",)))
    weak_result = analyze_binary(weak)
    weak_text = render_text("weak", weak, weak_result)
    assert "fortified_functions: none" in weak_text
    assert "score: 0/5" in weak_text


def test_unknown_type_and_machine() -> None:
    data = build_elf(e_type=4, machine=999, entry=0)
    image = parse_elf(data)
    result = analyze_binary(image)
    report = report_to_dict("odd", image, result)
    assert result.pie == "unknown"
    assert report["format"]["type"] == "CORE"
    assert report["format"]["machine"] == "UNKNOWN-0x3e7"


def test_cli_human_json_and_strict(tmp_path, capsys: pytest.CaptureFixture[str]) -> None:
    good = tmp_path / "good.elf"
    good.write_bytes(
        build_elf(
            bind_now=True,
            imports=("puts", "__printf_chk", "__memcpy_chk", "__stack_chk_fail"),
        )
    )
    assert main([str(good)]) == 0
    out = capsys.readouterr().out
    assert "protections:" in out
    assert "fortify: yes" in out
    assert "fortified_functions: __memcpy_chk, __printf_chk" in out
    assert "score: 5/5" in out
    assert main([str(good), "--strict"]) == 0
    capsys.readouterr()

    weak = tmp_path / "weak.elf"
    weak.write_bytes(build_elf(bind_now=False, imports=("puts",)))
    assert main([str(weak), "--strict"]) == 1
    assert "score: 2/5" in capsys.readouterr().out

    assert main([str(weak), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["file"] == str(weak)
    assert report["protections"]["canary"] == "no"
    assert report["fortified_functions"] == []
    assert report["score"] == 2

    assert main([str(tmp_path / "missing.elf")]) == 1
    assert "cannot read" in capsys.readouterr().err
    bad = tmp_path / "bad.elf"
    bad.write_bytes(b"not an elf")
    assert main([str(bad)]) == 1
    assert "error:" in capsys.readouterr().err

    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == "binharden 0.2.0"


def test_parser_errors() -> None:
    with pytest.raises(ELFError, match="too small"):
        parse_elf(b"\x7fELF")
    with pytest.raises(ELFError, match="bad magic"):
        parse_elf(b"not an elf file at all")
    good = build_elf()
    with pytest.raises(ELFError, match="unsupported ELF class"):
        parse_elf(_patch_header(good, 4, "B", 7))
    with pytest.raises(ELFError, match="unsupported ELF data encoding"):
        parse_elf(_patch_header(good, 5, "B", 3))
    with pytest.raises(ELFError, match="truncated inside the ELF header"):
        parse_elf(good[:20])
    with pytest.raises(ELFError, match="program header entry size"):
        parse_elf(_patch_header(good, 54, "H", 8))
    with pytest.raises(ELFError, match="program header table extends"):
        parse_elf(_patch_header(good, 32, "Q", 0x100000))
    with pytest.raises(ELFError, match="section header entry size"):
        parse_elf(_patch_header(good, 58, "H", 8))
    with pytest.raises(ELFError, match="section header table extends"):
        parse_elf(_patch_header(good, 40, "Q", 0x100000))


def test_parser_warning_paths() -> None:
    data = build_elf()
    bad_entsize = _patch_section(data, 3, 56, "Q", 4)
    assert any("invalid entry size" in warning for warning in parse_elf(bad_entsize).parse_warnings)
    bad_link = _patch_section(data, 3, 40, "I", 99)
    assert any(
        "invalid string table link" in warning for warning in parse_elf(bad_link).parse_warnings
    )
    wrong_link = _patch_section(data, 3, 40, "I", 1)
    assert any(
        "does not link to a string table" in warning
        for warning in parse_elf(wrong_link).parse_warnings
    )
    huge_size = _patch_section(data, 3, 32, "Q", 0x100000)
    assert any(
        "extends beyond end of file" in warning for warning in parse_elf(huge_size).parse_warnings
    )
    bad_shstr = parse_elf(build_elf(shstrndx_override=99))
    assert any("out of range" in warning for warning in bad_shstr.parse_warnings)


def test_extended_numbering_is_resolved() -> None:
    data = build_elf()
    extended = _patch_header(data, 60, "H", 0)
    extended = _patch_header(extended, 62, "H", 0xFFFF)
    extended = _patch_header(extended, 56, "H", 0xFFFF)
    original_phnum = struct.unpack_from("<H", data, 56)[0]
    extended = _patch_section(extended, 0, 32, "Q", 10)
    extended = _patch_section(extended, 0, 40, "I", 9)
    extended = _patch_section(extended, 0, 44, "I", original_phnum)
    image = parse_elf(extended)
    assert image.header.shnum == 10
    assert image.header.shstrndx == 9
    assert len(image.segments) == original_phnum
    assert [section.name for section in image.sections][1] == ".text"


def test_pie_kind_canary_variants_textrel_and_fortify() -> None:
    from dataclasses import replace

    pie = analyze_binary(parse_elf(build_elf(bind_now=True)))
    assert pie.pie_kind == "pie"
    shared = analyze_binary(parse_elf(build_elf(interp=False, pie_flag=False, bind_now=True)))
    assert shared.pie == "yes"
    assert shared.pie_kind == "shared"
    exec_report = analyze_binary(parse_elf(build_elf(e_type=2, gnu_stack=True)))
    assert exec_report.pie_kind == "exec"
    other = analyze_binary(parse_elf(build_elf(e_type=4, entry=0)))
    assert other.pie_kind == "other"

    local_canary = build_elf(bind_now=True, imports=("puts", "__stack_chk_fail_local"))
    result = analyze_binary(parse_elf(local_canary))
    assert result.canary == "yes"
    assert result.fortify == "no"

    fortified = build_elf(
        bind_now=True,
        imports=("puts", "__stack_chk_fail", "__memcpy_chk", "my_chk"),
    )
    result = analyze_binary(parse_elf(fortified))
    assert result.fortify == "yes"
    assert result.fortified_functions == ("__memcpy_chk", "my_chk")

    image = parse_elf(build_elf(bind_now=True))
    with_textrel = replace(image, dynamic=replace(image.dynamic, textrel=True))
    report = analyze_binary(with_textrel)
    assert report.textrel is True
    assert any("TEXTREL" in item for item in report.recommendations)
    assert report_to_dict("x", with_textrel, report)["textrel"] is True


def test_cli_multi_directory_stdin_and_min_score(
    tmp_path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import io
    import sys

    good_data = build_elf(
        bind_now=True,
        imports=("puts", "__printf_chk", "__stack_chk_fail"),
    )
    weak_data = build_elf(bind_now=False, imports=("puts",))
    bdir = tmp_path / "bins"
    nested = bdir / "nested"
    nested.mkdir(parents=True)
    (bdir / "good.elf").write_bytes(good_data)
    (nested / "weak.elf").write_bytes(weak_data)
    (bdir / "notes.txt").write_text("skip me", encoding="utf-8")

    assert main([str(bdir)]) == 0
    out = capsys.readouterr().out
    assert "== " in out and "good.elf" in out and "weak.elf" in out
    assert "notes.txt" not in out
    assert "total files: 2, score total: 7/10" in out

    assert main([str(bdir), "--min-score", "3"]) == 1
    capsys.readouterr()
    assert main([str(bdir), "--min-score", "2"]) == 0
    capsys.readouterr()
    assert main([str(bdir / "nested"), "--strict"]) == 1
    capsys.readouterr()

    assert main([str(bdir), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["file_count"] == 2
    assert data["score_total"] == 7
    assert data["max_score_total"] == 10
    assert len(data["files"]) == 2

    bad = tmp_path / "bad.bin"
    bad.write_bytes(b"not an elf")
    assert main([str(bdir / "good.elf"), str(bad)]) == 1
    captured = capsys.readouterr()
    assert "good.elf" in captured.out
    assert "bad.bin" in captured.err

    empty = tmp_path / "empty"
    empty.mkdir()
    assert main([str(empty)]) == 1
    assert "contains no ELF files" in capsys.readouterr().err

    monkeypatch.setattr(sys, "stdin", type("FakeStdin", (), {"buffer": io.BytesIO(good_data)})())
    assert main(["-", "--json"]) == 0
    stdin_data = json.loads(capsys.readouterr().out)
    assert stdin_data["file"] == "-"
    assert stdin_data["score"] == 5

    with pytest.raises(SystemExit) as exc:
        main([str(bdir / "good.elf"), "--min-score", "9"])
    assert exc.value.code == 2


def test_fuzz_mutated_elf_never_crashes() -> None:
    import contextlib
    import random

    good = bytearray(build_elf(bind_now=True, imports=("puts", "__printf_chk")))
    rng = random.Random(90210)
    for _ in range(250):
        mutated = bytearray(good)
        for _ in range(rng.randint(1, 5)):
            mutated[rng.randrange(len(mutated))] = rng.randrange(256)
        try:
            result = analyze_binary(parse_elf(bytes(mutated)))
        except ELFError:
            continue
        assert 0 <= result.score <= result.max_score
    for size in range(0, 80):
        with contextlib.suppress(ELFError):
            parse_elf(bytes(good[:size]))
