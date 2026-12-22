from dataclasses import replace

from scanner.models import Error
from scanner.reporters.markdown_report import (
    KNOWN_LIMITS,
    escape_cell,
    report_to_markdown,
)
from tests.conftest import build_report, make_finding


def test_markdown_report():
    report = build_report(
        [
            make_finding("info", "STG-001", "RES_1"),
            make_finding("high", "NSG-001", "RES_2"),
        ],
        2,
        0,
    )
    md = report_to_markdown(report)
    assert all(
        header in md
        for header in ["## Summary", "## Findings", "## Details", "## Known limits"]
    )
    assert (
        "|---|---|\n| critical | 0 |\n| high | 1 |\n| medium | 0 |\n| low | 0 |\n| info | 1 |\n\n"
        in md
    )
    assert (
        "|---|---|---|---|\n| high | NSG-001 | RES_2 | 7.1.5, 7.1.1 |\n| info | STG-001 | RES_1 | 9.2.5 |\n\n"
        in md
    )
    assert md.endswith("\n")
    assert "\r" not in md


def test_error_with_no_resource_id():
    report = build_report(
        [
            make_finding("info", "STG-001", None),
            make_finding("high", "NSG-001", None),
        ],
        2,
        0,
    )
    report_with_errors = replace(
        report,
        errors=[
            Error(
                resource_id=None,
                type="KV",
                check="KV-001",
                error="error",
                error_message="error msg",
            )
        ],
    )
    md = report_to_markdown(report_with_errors)
    assert "## Errors" in md
    assert "Errors: 1" in md
    assert "|---|---|---|---|---|\n| KV-001 | - | KV | error | error msg |\n\n" in md


def test_report_with_no_findings_and_one_error():
    report = build_report([])
    report_with_errors = replace(
        report,
        errors=[
            Error(
                resource_id=None,
                type="KV",
                check="KV-001",
                error="error",
                error_message="error msg",
            )
        ],
    )
    md = report_to_markdown(report_with_errors)
    assert "No findings found." in md
    assert "## Errors" in md
    assert md.rstrip().endswith(KNOWN_LIMITS[-1])


def test_escape_cell_handles_correctly():
    assert escape_cell("title|a|b|c") == r"title\|a\|b\|c"
    assert escape_cell("") == ""
    assert escape_cell("title") == "title"
    assert escape_cell("a\nb") == "a b"
