from typing import Any

from scanner.models import Finding, Severity
from scanner.common import build_finding_remediation

CHECK_ID = "STG-001"
TITLE = "Storage account allows public blob access"
TITLE_UNVERIFIED = (
    "Storage account public blob access setting is missing, null or unrecognised"
)
# {name} and {resource_group} are filled in per resource; if the resource dict
# lacks them the literal placeholders <name> / <rg> are shown instead.
REMEDIATION = (
    "az storage account update --name {name} --resource-group {resource_group} "
    "--allow-blob-public-access false"
)
PREVENTION = (
    "Set `allow_nested_items_to_be_public = false` explicitly in every storage "
    "block, and enforce it with a CI scan or Azure Policy."
)


def check_storage(data: dict[str, Any]) -> list[Finding]:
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
    remediation = build_finding_remediation(data, REMEDIATION)
    if value is True:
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
