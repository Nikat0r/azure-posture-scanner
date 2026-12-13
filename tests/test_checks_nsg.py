import pytest

from scanner.checks.nsg import check_nsg
from scanner.models import Severity

RESOURCE_ID = (
    "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg"
    "/providers/Microsoft.Network/networkSecurityGroups/nsgmem"
)
RULE_ID = RESOURCE_ID + "/securityRules/r1"


# --- the lab's contract: flawed twin is detected, secure twin is clean ---------


def test_flawed_fixture_check(flawed_nsg):
    findings = check_nsg(flawed_nsg)
    assert len(findings) == 2  # SSH + RDP
    assert {f.severity for f in findings} == {Severity.HIGH}
    assert {f.check_id for f in findings} == {"NSG-001"}
    expected_ids = {rule["id"] for rule in flawed_nsg["securityRules"]}
    assert {f.resource_id for f in findings} == expected_ids


def test_secure_fixture_check(secure_nsg):
    assert check_nsg(secure_nsg) == []


def test_remediation_names_the_resource(flawed_nsg):
    findings = check_nsg(flawed_nsg)
    assert findings  # sets drop duplicates
    rules_by_id = {rule["id"]: rule for rule in flawed_nsg["securityRules"]}
    for finding in findings:
        rule = rules_by_id[finding.resource_id]
        assert flawed_nsg["name"] in finding.remediation
        assert rule["name"] in finding.remediation
        assert rule["resourceGroup"] in finding.remediation
        for placeholder in ("<name>", "<rg>", "<nsg>"):  # no placeholder left
            assert placeholder not in finding.remediation


## --- edge cases, built in memory ------------------------------------------------


def make_nsg(nsg_name, resource_group, *rule_overrides):
    rules = [
        {
            "name": f"r{i}",
            "access": "Allow",
            "direction": "Inbound",
            "protocol": "Tcp",
            **overrides,
        }
        for i, overrides in enumerate(rule_overrides, start=1)
    ]
    return {
        "id": RESOURCE_ID,
        "name": nsg_name,
        "resourceGroup": resource_group,
        "securityRules": rules,
    }


@pytest.mark.parametrize(
    "rule_overrides, expected",
    [
        (
            {"id": RULE_ID, "sourceAddressPrefix": "*", "destinationPortRange": "22"},
            Severity.HIGH,
        ),
        (
            {
                "id": RULE_ID,
                "sourceAddressPrefix": "InterNET",
                "destinationPortRange": "*",
            },
            Severity.HIGH,
        ),
        (
            {
                "id": RULE_ID,
                "sourceAddressPrefixes": [""],
                "destinationPortRange": "22",
            },
            Severity.INFO,
        ),
        (
            {"id": RULE_ID, "sourceAddressPrefixes": [], "destinationPortRange": "22"},
            Severity.INFO,
        ),
        (
            {"id": RULE_ID, "sourceAddressPrefix": "*", "destinationPortRange": "-100"},
            None,
        ),
        (
            {
                "id": RULE_ID,
                "sourceAddressPrefix": "*",
                "destinationPortRange": "100-300",
            },
            None,
        ),
        (
            {
                "id": RULE_ID,
                "sourceAddressPrefix": "*",
                "destinationPortRange": "[80, 443, 22]",
            },
            None,
        ),
        (
            {
                "id": RULE_ID,
                "sourceAddressPrefix": "*",
                "destinationPortRanges": ["80", "443", "22"],
            },
            Severity.HIGH,
        ),
        (
            {
                "id": RULE_ID,
                "sourceAddressPrefix": "*",
                "destinationPortRange": "50-10",
            },
            None,
        ),
        (
            {
                "id": RULE_ID,
                "sourceAddressPrefix": "*",
                "destinationPortRange": "22-22",
            },
            Severity.HIGH,
        ),
        (
            {
                "id": RULE_ID,
                "sourceAddressPrefix": "*",
                "destinationPortRange": "22-3389",
            },
            Severity.HIGH,
        ),
        (
            {
                "id": RULE_ID,
                "sourceAddressPrefix": "*",
                "destinationPortRange": "22--3389",
            },
            None,
        ),
        ({"id": RULE_ID, "destinationPortRange": "22"}, Severity.INFO),
    ],
    ids=repr,
)
def test_rule_parsing(rule_overrides, expected):
    findings = check_nsg(make_nsg("nsgmem", "rg", rule_overrides))
    if expected is None:
        assert findings == []
    else:
        assert [f.severity for f in findings] == [expected]


def test_two_rules_in_one():
    [finding] = check_nsg(
        make_nsg(
            "nsgmem",
            "rg",
            {
                "id": RULE_ID,
                "sourceAddressPrefix": "*",
                "destinationPortRange": "5555",
            },
            {
                "id": RULE_ID + "_ssh",
                "sourceAddressPrefix": "*",
                "destinationPortRange": "22",
            },
        )
    )
    assert finding.severity == Severity.HIGH
    assert finding.resource_id == RULE_ID + "_ssh"


@pytest.mark.parametrize(
    "nsg",
    [
        {"securityRules": None},
        {"securityRules": ""},
        {"securityRules": False},
        {"securityRules": {}},
        {"securityRules": []},
        {},
        {"securityRules": {"a": 1}},
    ],
    ids=repr,
)
def test_malformed_security_rules_block(nsg):
    findings = check_nsg({"id": RESOURCE_ID, **nsg})
    assert findings == []


@pytest.mark.parametrize(
    "override",
    [
        {"access": "Deny"},
        {"direction": "Outbound"},
        {"protocol": "Udp"},
        {"access": None},
    ],
    ids=["deny", "outbound", "udp", "access_missing"],
)
def test_guards(override):
    assert (
        check_nsg(
            make_nsg(
                "nsgmem",
                "rg",
                {
                    "id": RULE_ID,
                    "name": None,
                    "sourceAddressPrefix": "*",
                    "destinationPortRange": "22",
                    **override,
                },
            )
        )
        == []
    )


def test_missing_name_falls_back_to_placeholders():
    [finding] = check_nsg(
        make_nsg(
            None,
            None,
            {
                "id": RULE_ID,
                "name": None,
                "sourceAddressPrefix": "*",
                "destinationPortRange": "22",
            },
        )
    )
    assert "<name>" in finding.remediation
    assert "<rg>" in finding.remediation
    assert "<nsg>" in finding.remediation


def test_missing_id_raises():
    with pytest.raises(KeyError):
        check_nsg(make_nsg("nsgmem", "rg", {}))
