import json
from dataclasses import asdict
from typing import Any

from scanner.models import Report
from scanner.reporters.common import severity_counts, sorted_findings


def report_to_dict(report: Report) -> dict[str, Any]:
    summary = severity_counts(report.findings)
    findings = sorted_findings(report.findings)
    return {
        "schema_version": 1,
        "summary": summary,
        **asdict(report),
        "findings": [asdict(f) for f in findings],
    }


def report_to_json(report: Report) -> str:
    return json.dumps(report_to_dict(report), indent=2) + "\n"
