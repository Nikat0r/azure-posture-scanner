from typing import Any


def build_finding_remediation(
    data: dict[str, Any], remediation: str, **extra: str
) -> str:
    """Helper that builds the remediation string, used in all checks."""
    return remediation.format(
        name=data.get("name") or "<name>",
        resource_group=data.get("resourceGroup") or "<rg>",
        **extra,
    )
