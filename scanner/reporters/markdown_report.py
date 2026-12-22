import json

from scanner.benchmarks import BENCHMARKS
from scanner.models import Report
from scanner.reporters.common import severity_counts, sorted_findings

# Shown at the end of every Markdown report, so a clean result is never read
# as "this subscription is secure".
KNOWN_LIMITS = [
    "Covers three resource types (storage accounts, key vaults, network security "
    "groups) and four checks. Anything else in the subscription is not assessed.",
    "Reads configuration only, as `az` reports it. It does not see activity, "
    "data or what is actually reachable.",
    "NSG-001 judges each rule on its own: it ignores rule priority, so a "
    "higher-priority deny rule does not clear a finding, and it does not check "
    "whether the NSG is attached to anything.",
    "NSG-001 detects only `*`, `Internet`, `Any`, `0.0.0.0/0` and `::/0` as "
    "internet sources. Wide ranges such as `0.0.0.0/1` are missed, and so is "
    "RDP over UDP 3389.",
    "CIS references point to one benchmark version; control numbers change "
    "between versions.",
]


def escape_cell(value: object) -> str:
    return str(value).replace("|", r"\|").replace("\n", " ")


def resource_name(resource_id: str | None) -> str:
    return resource_id.rsplit("/", 1)[-1] if resource_id else "-"


def table_row(cells: list[object]) -> str:
    """One Markdown table row. Every cell is escaped here."""
    return "| " + " | ".join(escape_cell(c) for c in cells) + " |"


def table(columns: list[str], rows: list[list[object]]) -> list[str]:
    """Header, separator, then one line per row, followed by a blank line."""
    return (
        [table_row(columns), "|" + "---|" * len(columns)]
        + [table_row(r) for r in rows]
        + [""]
    )


def make_details(report: Report) -> list[str]:
    lines: list[str] = []
    for f in sorted_findings(report.findings):
        lines.extend([f"### {f.check_id} - {resource_name(f.resource_id)}", ""])
        lines.extend([f"**{f.title}** ({f.severity})", ""])
        lines.extend([f"Resource: `{f.resource_id}`", ""])
        lines.extend(["Observed:", ""])
        if isinstance(f.observed, dict):
            lines.extend(["```json", json.dumps(f.observed, indent=2), "```", ""])
        else:
            lines.extend([f"`{json.dumps(f.observed)}`", ""])
        lines.extend([f"**Fix:** `{f.remediation}`", ""])
        lines.extend([f"**Prevent:** {f.prevention}", ""])
        controls = [f"{ctrl.id} {ctrl.title}" for ctrl in BENCHMARKS[f.check_id]]
        lines.extend([f"**CIS:** {', '.join(controls)}", ""])
    return lines


def report_to_markdown(report: Report) -> str:
    lines: list[str] = ["# Azure security scan", ""]
    lines.extend(
        [
            f"Scanned: {report.scanned} - Skipped: {report.skipped} - Errors: {len(report.errors)}",
            "",
        ]
    )
    lines.extend(["## Summary", ""])
    if not report.findings:
        lines.extend(["No findings found.", ""])
    else:
        summary_rows = [
            [sev, count] for sev, count in severity_counts(report.findings).items()
        ]
        lines.extend(table(["Severity", "Count"], summary_rows))
        lines.extend(["## Findings", ""])
        findings_rows = [
            [
                f.severity,
                f.check_id,
                resource_name(f.resource_id),
                ", ".join(ctrl.id for ctrl in BENCHMARKS[f.check_id]),
            ]
            for f in sorted_findings(report.findings)
        ]
        lines.extend(table(["Severity", "Check", "Resource", "CIS"], findings_rows))
        lines.extend(["## Details", ""])
        lines.extend(make_details(report))
    if report.errors:
        lines.extend(["## Errors", ""])
        error_rows = [
            [
                e.check,
                resource_name(e.resource_id),
                e.type,
                e.error,
                e.error_message,
            ]
            for e in report.errors
        ]
        lines.extend(
            table(
                ["Check", "Resource", "Type", "Error", "Error message"], error_rows
            )
        )
    lines.extend(["## Known limits", ""])
    lines.extend(f"- {limit}" for limit in KNOWN_LIMITS)
    return "\n".join(lines) + "\n"
