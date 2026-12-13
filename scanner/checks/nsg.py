from typing import Any

from scanner.common import build_finding_remediation
from scanner.models import Finding, Severity

CHECK_ID = "NSG-001"
TITLE = "Network security group contains insecure rules"
TITLE_UNVERIFIED = "Network security group rules configuration is malformed"
# {name} and {resource_group} are filled in per resource; if the resource dict
# lacks them the literal placeholders <name> / <rg> are shown instead.
# {name} / {resource_group} come from the rule dict; {nsg_name} from the NSG.
REMEDIATION = (
    "Restrict the source to trusted addresses: "
    "az network nsg rule update --resource-group {resource_group} "
    "--nsg-name {nsg_name} --name {name} --source-address-prefixes <trusted-ip>/32 "
    "(or remove it: az network nsg rule delete --resource-group {resource_group} "
    "--nsg-name {nsg_name} --name {name})"
)
PREVENTION = (
    "Never use `*`, `Internet`, `Any` or `0.0.0.0/0` as `source_address_prefix` "
    "on rules that allow SSH (22) or RDP (3389). Reach VMs through Azure Bastion "
    "or Just-In-Time VM access instead, and enforce it with a CI scan or Azure Policy."
)


def build_artifact_list(
    artifact_list: list[str] | None, artifact: str | None
) -> list[str]:
    return [a for a in (artifact_list or []) + [artifact] if a]


def is_open_to_internet(artifact_list: list[str]) -> bool:
    if artifact_list:
        for artifact in artifact_list:
            if artifact.lower() in [
                "*",
                "internet",
                "0.0.0.0/0",
                "any",
                "::/0",
            ]:  # very wide CIDRs like /1 slip through
                return True
    return False


def is_target_ports(artifact_list: list[str]) -> bool:
    for artifact in artifact_list:
        if artifact in ["22", "3389", "*"]:
            return True
        if "-" in artifact:
            low, high = artifact.split("-", 1)
            if low.isdigit() and high.isdigit():
                low, high = int(low), int(high)
                if low <= 22 <= high or low <= 3389 <= high:
                    return True
    return False


def check_nsg(data: dict[str, Any]) -> list[Finding]:
    """NSG-001: flag NSG rules that expose SSH or RDP to the internet

    Input: one network security group dict as returned by `az network nsg show`.
    Output: [] if safe, otherwise one finding per insecure rule.

    Only custom `securityRules` are checked; Azure's default rules never
    expose 22/3389 to the internet. A rule is insecure when ALL of:
      - access is Allow and direction is Inbound
      - protocol is Tcp or *
      - source is open to the internet: *, Internet, Any, 0.0.0.0/0 or ::/0
      - destination ports cover 22 or 3389: an exact port, a range such as
        "20-30", or *
    Values are compared case-insensitively, and the singular / plural fields
    (sourceAddressPrefix / sourceAddressPrefixes, destinationPortRange /
    destinationPortRanges) are merged, since Azure fills either one.

    Severity:
      - HIGH  -> source and ports both present and both match.
      - INFO  -> sources or ports are missing entirely. We cannot verify the
                 rule, so we must not report it as secure.
    `observed` holds the rule name and the merged source / port lists.

    Known limitations:
      - a non-string access / direction / protocol skips the rule
        (fails open).
      - wide CIDRs other than /0 (e.g. 0.0.0.0/1) are not detected.
      - RDP over UDP 3389 is not covered.
      - malformed port behavior (e.g "-100", "50-10", "22--3389") give no findings

    A rule without an `id` raises KeyError: a finding without a resource id
    is useless."""
    findings = []
    security_rules = data.get("securityRules") or []
    for rule in security_rules:
        if isinstance(rule, dict):
            access = rule.get("access")
            if not isinstance(access, str) or access.lower() != "allow":
                continue
            direction = rule.get("direction")
            if not isinstance(direction, str) or direction.lower() != "inbound":
                continue
            protocol = rule.get("protocol")
            if not isinstance(protocol, str) or protocol.lower() not in ["tcp", "*"]:
                continue
            sources = build_artifact_list(
                rule.get("sourceAddressPrefixes"), rule.get("sourceAddressPrefix")
            )
            ports = build_artifact_list(
                rule.get("destinationPortRanges"), rule.get("destinationPortRange")
            )
            if sources and not is_open_to_internet(sources):
                continue
            if ports and not is_target_ports(ports):
                continue
            if sources and ports:
                title, severity = TITLE, Severity.HIGH
            else:
                title, severity = TITLE_UNVERIFIED, Severity.INFO
            findings.append(
                Finding(
                    check_id=CHECK_ID,
                    title=title,
                    severity=severity,
                    resource_id=rule["id"],
                    observed={
                        "rule_name": rule.get("name") or "Unnamed rule",
                        "sources": sources,
                        "ports": ports,
                    },
                    remediation=build_finding_remediation(
                        rule, REMEDIATION, nsg_name=data.get("name") or "<nsg>"
                    ),
                    prevention=PREVENTION,
                )
            )
    return findings  # empty/absent/null sec_rules == no finding
