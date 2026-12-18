"""Tests for 0.3.0 features."""

from __future__ import annotations

from dataclasses import replace

from elfgen import build_elf

from binharden.analysis import analyze_binary
from binharden.elf import GNU_PROPERTY_X86_FEATURE_1_AND, parse_elf
from binharden.report import render_text, report_to_dict


def test_v030_cet_fields_and_recommendation() -> None:
    image = parse_elf(build_elf(imports=("puts", "__stack_chk_fail", "__printf_chk")))
    base = analyze_binary(image)
    assert base.ibt == "unknown" and base.shstk == "unknown"
    assert all("IBT" not in item for item in base.recommendations)
    cet = replace(image, gnu_properties=((GNU_PROPERTY_X86_FEATURE_1_AND, 3),))
    report = analyze_binary(cet)
    assert report.ibt == "yes" and report.shstk == "yes"
    assert all("IBT" not in item for item in report.recommendations)
    partial = analyze_binary(replace(image, gnu_properties=((GNU_PROPERTY_X86_FEATURE_1_AND, 1),)))
    assert partial.ibt == "yes" and partial.shstk == "no"
    assert any("IBT and SHSTK" in item for item in partial.recommendations)
    as_dict = report_to_dict("sample", cet, report)
    assert as_dict["protections"]["ibt"] == "yes"
    assert as_dict["protections"]["shstk"] == "yes"
    text = render_text("sample", cet, report)
    assert "  ibt: yes" in text and "  shstk: yes" in text
