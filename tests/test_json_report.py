import json

from scanner.models import Finding, Report
from scanner.reporters.json_report import report_to_dict, report_to_json
from scanner.runner import run

# --- Helper functions ---------


def make_finding(severity, check_id="TEST-001", resource_id="r"):
    return Finding(
        check_id=check_id,
        title="t",
        severity=severity,
        resource_id=resource_id,
        observed=None,
        remediation="fix",
        prevention="prevent",
    )


def _build_report(findings, scanned=None, skipped=0):
    return Report(
        scanned=len(findings) if scanned is None else scanned,
        skipped=skipped,
        findings=findings,
        errors=[],
    )


# --- Main tests ---------


def test_report_to_dict():
    assert report_to_dict(
        _build_report(
            [
                make_finding("info"),
                make_finding("high"),
            ]
        )
    )["summary"] == {
        "critical": 0,
        "high": 1,
        "medium": 0,
        "low": 0,
        "info": 1,
    }


def test_summary_is_first():
    report = _build_report(
        [
            make_finding("info"),
            make_finding("high"),
        ]
    )
    assert list(report_to_dict(report))[0] == "summary"


def test_empty_report():
    resulting_dict = report_to_dict(_build_report([]))
    assert resulting_dict["summary"] == {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }
    assert resulting_dict["findings"] == []


def test_dict_sorting():
    findings = report_to_dict(
        _build_report(
            [
                make_finding("info"),
                make_finding("high"),
                make_finding("critical"),
                make_finding("low"),
                make_finding("low"),
                make_finding("medium"),
                make_finding("info"),
            ]
        )
    )["findings"]
    assert [f["severity"] for f in findings] == [
        "critical",
        "high",
        "medium",
        "low",
        "low",
        "info",
        "info",
    ]


def test_dict_determinism():  # same findings in a shuffled order produce identical output.
    assert report_to_dict(
        _build_report(
            [
                make_finding("info"),
                make_finding("high"),
            ]
        )
    ) == report_to_dict(
        _build_report(
            [
                make_finding("high"),
                make_finding("info"),
            ]
        )
    )


def test_ties_broken_by_check_id_then_resource_id():
    report = _build_report(
        [
            make_finding("info", "NSG-001", "r1"),
            make_finding("info", "KV-001", "r1"),
            make_finding("low", "T4", "r5"),
            make_finding("low", "T4", "r4"),
        ]
    )
    findings = report_to_dict(report)["findings"]
    assert [(f["check_id"], f["resource_id"]) for f in findings] == [
        ("T4", "r4"),
        ("T4", "r5"),
        ("KV-001", "r1"),
        ("NSG-001", "r1"),
    ]


def test_json_round_trip():
    report = _build_report(
        [
            make_finding("info"),
            make_finding("high"),
        ]
    )
    assert json.loads(report_to_json(report)) == report_to_dict(report)


def test_end_to_end(all_fixtures):
    report = run(all_fixtures)
    parsed = json.loads(report_to_json(report))
    assert parsed["summary"] == {
        "critical": 0,
        "high": 2,
        "medium": 3,
        "low": 0,
        "info": 0,
    }
