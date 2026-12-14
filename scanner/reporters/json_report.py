import json
from dataclasses import asdict
from typing import Any

from scanner.models import Report, Severity

SEVERITY_RANK = {s: i for i, s in enumerate(Severity)}


def report_to_dict(report: Report) -> dict[str, Any]:
    summary = {
        s.value: sum(1 for f in report.findings if f.severity == s) for s in Severity
    }
    findings = sorted(
        report.findings,
        key=lambda f: (SEVERITY_RANK[f.severity], f.check_id, f.resource_id),
    )
    return {
        "summary": summary,
        **asdict(report),
        "findings": [asdict(f) for f in findings],
    }


def report_to_json(report: Report) -> str:
    return json.dumps(report_to_dict(report), indent=2)
