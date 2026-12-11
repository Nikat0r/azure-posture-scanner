import pytest

from scanner.checks.key_vault import check_key_vault
from scanner.models import Severity

RESOURCE_ID = (
    "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg"
    "/providers/Microsoft.KeyVault/vaults/kvmem"
)


# --- the lab's contract: flawed twin is detected, secure twin is clean ---------


def test_flawed_fixture_check(flawed_key_vault):
    [finding] = check_key_vault(flawed_key_vault)  # unpacking asserts exactly one
    assert finding.check_id == "KV-001"
    assert finding.severity == Severity.MEDIUM
    assert finding.resource_id == flawed_key_vault["id"]
    assert finding.observed is None


def test_secure_fixture_check(secure_key_vault):
    assert check_key_vault(secure_key_vault) == []


def test_remediation_names_the_resource(flawed_key_vault):
    [finding] = check_key_vault(flawed_key_vault)
    assert flawed_key_vault["name"] in finding.remediation
    assert flawed_key_vault["resourceGroup"] in finding.remediation
    assert "<" not in finding.remediation  # no placeholders left


# --- edge cases, built in memory ------------------------------------------------


def test_explicit_true_is_clean():
    assert (
        check_key_vault(
            {"id": RESOURCE_ID, "properties": {"enablePurgeProtection": True}}
        )
        == []
    )


@pytest.mark.parametrize(
    "extra, expected",
    [
        ({"properties": {"enablePurgeProtection": False}}, False),
        ({"properties": {"enablePurgeProtection": None}}, None),
        ({"properties": {}}, None),
        ({"properties": None}, None),
        ({}, None),
    ],
    ids=[
        "false",
        "explicit_null",
        "key_missing",
        "properties_null",
        "properties_missing",
    ],
)
def test_not_enabled_is_high(extra, expected):
    [finding] = check_key_vault({"id": RESOURCE_ID, **extra})
    assert finding.severity == Severity.MEDIUM
    assert finding.observed is expected


@pytest.mark.parametrize(
    "value",
    ["1", "0", "True", "False", "true", "false", 1, 0, [], {}],
    ids=repr,
)
def test_anything_else_is_info(value):
    resource = {"id": RESOURCE_ID, "properties": {"enablePurgeProtection": value}}
    [finding] = check_key_vault(resource)
    assert finding.severity == Severity.INFO
    assert finding.observed == value


def test_missing_name_falls_back_to_placeholders():
    [finding] = check_key_vault(
        {"id": RESOURCE_ID, "properties": {"enablePurgeProtection": False}}
    )
    assert "<name>" in finding.remediation
    assert "<rg>" in finding.remediation


def test_missing_id_raises():
    with pytest.raises(KeyError):
        check_key_vault({"properties": {"enablePurgeProtection": False}})
