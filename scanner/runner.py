from typing import Any

from scanner.checks.key_vault import check_key_vault
from scanner.checks.nsg import check_nsg
from scanner.checks.storage import check_storage
from scanner.models import Error, Finding, Report

CHECKS = {
    "microsoft.storage/storageaccounts": check_storage,
    "microsoft.keyvault/vaults": check_key_vault,
    "microsoft.network/networksecuritygroups": check_nsg,
}


def run(resources: list[Any]) -> Report:
    """Dispatch each resource to its checks by type and collect the results.

    Unknown or missing types are skipped and counted. An exception in one
    check is recorded as an Error and does not stop the scan."""
    scanned, skipped = 0, 0
    findings: list[Finding] = []
    errors: list[Error] = []
    for resource in resources:
        if not isinstance(resource, dict):
            skipped += 1
            continue
        resource_type = resource.get("type")
        if not isinstance(resource_type, str) or resource_type.lower() not in CHECKS:
            skipped += 1
            continue
        scanned += 1
        check = CHECKS[resource_type.lower()]
        try:
            findings.extend(check(resource))
        except Exception as e:
            errors.append(
                Error(
                    resource_id=resource.get("id"),
                    type=resource_type,
                    check=check.__name__,
                    error=type(e).__name__,
                    error_message=str(e),
                )
            )
    return Report(scanned=scanned, skipped=skipped, findings=findings, errors=errors)
