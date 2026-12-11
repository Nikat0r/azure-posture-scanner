from typing import Any


def build_finding_remediation(data: dict[str, Any], remediation: str) -> str:
    """Helper that builds the remediation string, used in all checks."""
    return remediation.format(
        name=data.get("name", "<name>"),
        resource_group=data.get("resourceGroup", "<rg>"),
    )
