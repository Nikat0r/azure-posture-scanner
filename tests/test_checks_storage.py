import pytest

from scanner.checks.storage import check_storage
from scanner.models import Severity

RESOURCE_ID = (
    "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg"
    "/providers/Microsoft.Storage/storageAccounts/stmem"
)


# --- the lab's contract: flawed twin is detected, secure twin is clean ---------


def test_flawed_fixture_check(flawed_storage):
    [finding] = check_storage(flawed_storage)  # unpacking asserts exactly one
    assert finding.check_id == "STG-001"
    assert finding.severity == Severity.MEDIUM
    assert finding.resource_id == flawed_storage["id"]
    assert finding.observed is True


def test_secure_fixture_check(secure_storage):
    assert check_storage(secure_storage) == []


def test_remediation_names_the_resource(flawed_storage):
    [finding] = check_storage(flawed_storage)
    assert flawed_storage["name"] in finding.remediation
    assert flawed_storage["resourceGroup"] in finding.remediation
    assert "<" not in finding.remediation  # no placeholders left


# --- edge cases, built in memory ------------------------------------------------


def test_explicit_false_is_clean():
    assert check_storage({"id": RESOURCE_ID, "allowBlobPublicAccess": False}) == []


@pytest.mark.parametrize(
    "resource",
    [
        {"id": RESOURCE_ID, "allowBlobPublicAccess": None},
        {"id": RESOURCE_ID},
    ],
    ids=["null", "missing"],
)
def test_null_or_missing_is_info(resource):
    [finding] = check_storage(resource)
    assert finding.severity == Severity.INFO
    assert finding.resource_id == RESOURCE_ID
    assert finding.observed is None


@pytest.mark.parametrize(
    "value", ["true", "false", "True", "False", 1, 0, "1", "0", [], {}], ids=repr
)
def test_unexpected_value_is_never_treated_as_secure(value):
    [finding] = check_storage({"id": RESOURCE_ID, "allowBlobPublicAccess": value})
    assert finding.severity == Severity.INFO
    assert finding.observed == value


def test_missing_name_falls_back_to_placeholders():
    [finding] = check_storage({"id": RESOURCE_ID, "allowBlobPublicAccess": True})
    assert "<name>" in finding.remediation
    assert "<rg>" in finding.remediation


def test_missing_id_raises():
    with pytest.raises(KeyError):
        check_storage({"allowBlobPublicAccess": True})
