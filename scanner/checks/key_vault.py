from typing import Any

from scanner.models import Finding, Severity
from scanner.common import build_finding_remediation

CHECK_ID = "KV-001"
TITLE = "Key vault does not have purge protection enabled"
TITLE_UNVERIFIED = "Key vault purge protection setting is unrecognised"
# {name} and {resource_group} are filled in per resource; if the resource dict
# lacks them the literal placeholders <name> / <rg> are shown instead.
REMEDIATION = (
    "az keyvault update --name {name} --resource-group {resource_group} "
    "--enable-purge-protection true"
)
PREVENTION = (
    "Set `purge_protection_enabled = true` explicitly in every key vault "
    "block, and enforce it with a CI scan or Azure Policy."
)


def check_key_vault(data: dict[str, Any]) -> list[Finding]:
    """KV-001: flag key vaults that don't have purge protection enabled

    Input: one key vault dict as returned by `az keyvault show`.
    Output: [] if safe, otherwise a one-element list.

    The value enablePurgeProtection lives nested under properties
    so we must check for its parent's existence and state first.
    A null or missing properties block counts as not enabled (MEDIUM).

    `enablePurgeProtection` handling:
      - True             -> [] (the only value that proves the KV is safe).
      - False / Null /   -> MEDIUM. It leaves your encryption keys vulnerable
        missing             to permanent, irreversible destruction by a malicious
                            insider or compromised admin account.
      - anything else    -> INFO ("set it explicitly"). We cannot verify the
                            state, so we must not report it as secure. The raw
                            value is kept in `observed` so a surprise such as
                            the string "true" is visible in the report.

    `id` is required: a finding without a resource id is useless, so a missing
    one raises KeyError."""
    props = data.get("properties") or {}
    value = props.get("enablePurgeProtection")
    if value is True:
        return []
    remediation = build_finding_remediation(data, REMEDIATION)
    if value is False or value is None:
        title, severity = TITLE, Severity.MEDIUM
    else:
        title, severity = TITLE_UNVERIFIED, Severity.INFO
    return [
        Finding(
            check_id=CHECK_ID,
            title=title,
            severity=severity,
            resource_id=data["id"],
            observed=value,
            remediation=remediation,
            prevention=PREVENTION,
        )
    ]
