from scanner.models import Finding, Severity

SEVERITY_RANK = {s: i for i, s in enumerate(Severity)}


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    """Count findings per severity. Every severity is present,
    even at 0, so readers can rely on the keys."""
    return {s.value: sum(1 for f in findings if f.severity == s) for s in Severity}


def sorted_findings(findings: list[Finding]) -> list[Finding]:
    """Helper that sorts findings by severity first, then tie-breaking by
    check_id and resource_id, so the order is deterministic."""
    return sorted(
        findings,
        key=lambda f: (SEVERITY_RANK[f.severity], f.check_id, f.resource_id),
    )
