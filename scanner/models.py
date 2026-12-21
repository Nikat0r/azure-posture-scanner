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


@dataclass(frozen=True)
class Error:
    """
    Represents a scanner error, for report readablity.

    resource_id: ID of the resource where the error occured
    type: Type of resource, included to cover for when resource_id is null.
    check: Check where the exception was raised, for traceability.
    error: Exception class name.
    error_message: Message given by the exception
    """

    resource_id: str | None
    type: str
    check: str
    error: str
    error_message: str


@dataclass(frozen=True)
class Report:
    """
    Represents a generated scanner report.

    scanned: Number of resources scanned.
    skipped: Number of resources skipped due to malformed/missing "type".
    findings: List of all findings across all resources.
    errors: List of all errors across all resources.
    """

    scanned: int
    skipped: int
    findings: list[Finding]
    errors: list[Error]


@dataclass(frozen=True)
class Control:
    """
    Represents a benchmark control.

    benchmark: Benchmark used.
    version: Benchmark version the id refers to.
    id: Id of the control.
    title: Title of the control.
    """

    benchmark: str
    version: str
    id: str
    title: str
