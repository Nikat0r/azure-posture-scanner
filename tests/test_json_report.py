import json

from scanner.models import Finding, Report
from scanner.reporters.json_report import report_to_dict, report_to_json
from scanner.runner import run

# --- Helper functions ---------


def make_finding(severity, check_id="TEST-001"):
    return Finding(
        check_id=check_id,
        title="t",
        severity=severity,
        resource_id="r",
        observed=None,
        remediation="fix",
        prevention="prevent",
    )


def _build_report(scanned, skipped, severities):
    findings = [make_finding(s) for s in severities]
    return Report(
        scanned=scanned,
        skipped=skipped,
        findings=findings,
        errors=[],
    )


# --- Main tests ---------


def test_report_to_dict():
    assert report_to_dict(_build_report(2, 0, ["info", "high"]))["summary"] == {
        "critical": 0,
        "high": 1,
        "medium": 0,
        "low": 0,
        "info": 1,
    }


def test_summary_is_first():
    assert list(report_to_dict(_build_report(2, 0, ["info", "high"])))[0] == "summary"


def test_empty_report():
    resulting_dict = report_to_dict(_build_report(0, 0, []))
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
            7, 0, ["info", "high", "critical", "low", "low", "medium", "info"]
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
    assert report_to_dict(_build_report(2, 0, ["high", "info"])) == report_to_dict(
        _build_report(2, 0, ["info", "high"])
    )


def test_json_round_trip():
    report = _build_report(2, 0, ["info", "high"])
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
