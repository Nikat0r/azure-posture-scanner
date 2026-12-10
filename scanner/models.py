from dataclasses import dataclass
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass(frozen=True)
class Finding:
    """
    Represents a security finding in the system.

    check_id: Unique identifier for the check.
    title: Title of the finding.
    severity: Severity level of the finding.
    resource_id: Identifier for the affected resource.
    observed: The actual value or state that triggered the finding.
    remediation: Steps to remediate the issue.
    prevention: Measures to prevent the issue from occurring again.
    """

    check_id: str
    title: str
    severity: Severity
    resource_id: str
    observed: Any
    remediation: str
    prevention: str
