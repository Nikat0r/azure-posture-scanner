from typing import Any

from scanner.common import build_finding_remediation
from scanner.models import Finding, Severity

# -----------PUBLIC ACCESS CHECK CONSTANTS-----------------------------------------------------------
PUBLIC_ACCESS_ID = "STG-001"
PUBLIC_ACCESS_TITLE = "Storage account allows public blob access"
PUBLIC_ACCESS_TITLE_UNVERIFIED = (
    "Storage account public blob access setting is missing, null or unrecognised"
)
# {name} and {resource_group} are filled in per resource; if the resource dict
# lacks them the literal placeholders <name> / <rg> are shown instead.
PUBLIC_ACCESS_REMEDIATION = (
    "az storage account update --name {name} --resource-group {resource_group} "
    "--allow-blob-public-access false"
)
PUBLIC_ACCESS_PREVENTION = (
    "Set `allow_nested_items_to_be_public = false` explicitly in every storage "
    "block, and enforce it with a CI scan or Azure Policy."
)
# -----------HTTPS ONLY CHECK CONSTANTS-----------------------------------------------------------
HTTPS_ONLY_ID = "STG-002"
HTTPS_ONLY_TITLE = "Storage account allows insecure HTTP traffic"
HTTPS_ONLY_TITLE_UNVERIFIED = (
    "Storage account https only traffic setting is missing, null or unrecognised"
)
# {name} and {resource_group} are filled in per resource; if the resource dict
# lacks them the literal placeholders <name> / <rg> are shown instead.
HTTPS_ONLY_REMEDIATION = (
    "az storage account update --name {name} --resource-group {resource_group} "
    "--https-only true"
)
HTTPS_ONLY_PREVENTION = (
    "Set `https_traffic_only_enabled = true` explicitly in every storage "
    "block, and enforce it with a CI scan or Azure Policy."
)


def check_https_only(data: dict[str, Any]) -> list[Finding]:
    """STG-002: flag storage accounts that allow http traffic.

    Input: one storage account dict as returned by `az storage account show`.
    Output: [] if safe, otherwise a one-element list.

    `enableHttpsTrafficOnly` handling:
      - True             -> [] (the only value that proves the account is safe).
      - False            -> MEDIUM. exploiting it requires an attacker on the network path (MITM),
                            so it's less direct than public access.
      - null / missing / -> INFO ("set it explicitly"). We cannot verify the
        anything else       state, so we must not report it as secure. The raw
                            value is kept in `observed` so a surprise such as
                            the string "true" is visible in the report.

    `id` is required: a finding without a resource id is useless, so a missing
    one raises KeyError."""
    value = data.get("enableHttpsTrafficOnly")
    if value is True:
        return []
    remediation = build_finding_remediation(data, HTTPS_ONLY_REMEDIATION)
    if value is False:
        title, severity = HTTPS_ONLY_TITLE, Severity.MEDIUM
    else:
        title, severity = HTTPS_ONLY_TITLE_UNVERIFIED, Severity.INFO
    return [
        Finding(
            check_id=HTTPS_ONLY_ID,
            title=title,
            severity=severity,
            resource_id=data["id"],
            observed=value,
            remediation=remediation,
            prevention=HTTPS_ONLY_PREVENTION,
        )
    ]


def check_public_access(data: dict[str, Any]) -> list[Finding]:
    """STG-001: flag storage accounts that allow public blob access.

    Input: one storage account dict as returned by `az storage account show`.
    Output: [] if safe, otherwise a one-element list.

    `allowBlobPublicAccess` handling:
      - False            -> [] (the only value that proves the account is safe).
      - True             -> MEDIUM. The account-level flag only *permits* public
                            containers; it does not expose data by itself.
      - null / missing / -> INFO ("set it explicitly"). We cannot verify the
        anything else       state, so we must not report it as secure. The raw
                            value is kept in `observed` so a surprise such as
                            the string "true" is visible in the report.

    `id` is required: a finding without a resource id is useless, so a missing
    one raises KeyError."""
    value = data.get("allowBlobPublicAccess")
    if value is False:
        return []
    remediation = build_finding_remediation(data, PUBLIC_ACCESS_REMEDIATION)
    if value is True:
        title, severity = PUBLIC_ACCESS_TITLE, Severity.MEDIUM
    else:
        title, severity = PUBLIC_ACCESS_TITLE_UNVERIFIED, Severity.INFO
    return [
        Finding(
            check_id=PUBLIC_ACCESS_ID,
            title=title,
            severity=severity,
            resource_id=data["id"],
            observed=value,
            remediation=remediation,
            prevention=PUBLIC_ACCESS_PREVENTION,
        )
    ]


def check_storage(data: dict[str, Any]) -> list[Finding]:
    """Storage accounts main checker function, calls other specific check functions
    and returns a list of findings across all checks"""
    return check_public_access(data) + check_https_only(data)
