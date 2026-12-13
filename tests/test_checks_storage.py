import pytest

from scanner.checks.storage import check_https_only, check_public_access, check_storage
from scanner.models import Severity

RESOURCE_ID = (
    "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg"
    "/providers/Microsoft.Storage/storageAccounts/stmem"
)

# --- the lab's contract: flawed twin is detected, secure twin is clean ---------


def test_flawed_fixture_check(flawed_storage):
    findings = check_storage(flawed_storage)
    assert len(findings) == 2
    by_id = {f.check_id: f for f in findings}
    assert by_id["STG-001"].observed is True
    assert by_id["STG-002"].observed is False


def test_secure_fixture_check(secure_storage):
    assert check_storage(secure_storage) == []


# ---PUBLIC ACCESS CHECK TESTS----------------------------------------------------


def test_public_access_remediation_names_the_resource(flawed_storage):
    [finding] = check_public_access(flawed_storage)
    assert flawed_storage["name"] in finding.remediation
    assert flawed_storage["resourceGroup"] in finding.remediation
    assert "<" not in finding.remediation  # no placeholders left


# --- edge cases, built in memory ------------------------------------------------


def test_public_access_explicit_false_is_clean():
    assert (
        check_public_access({"id": RESOURCE_ID, "allowBlobPublicAccess": False}) == []
    )


@pytest.mark.parametrize(
    "resource",
    [
        {"id": RESOURCE_ID, "allowBlobPublicAccess": None},
        {"id": RESOURCE_ID},
    ],
    ids=["null", "missing"],
)
def test_public_access_null_or_missing_is_info(resource):
    [finding] = check_public_access(resource)
    assert finding.severity == Severity.INFO
    assert finding.resource_id == RESOURCE_ID
    assert finding.observed is None


@pytest.mark.parametrize(
    "value", ["true", "false", "True", "False", 1, 0, "1", "0", [], {}], ids=repr
)
def test_public_access_unexpected_value_is_never_treated_as_secure(value):
    [finding] = check_public_access({"id": RESOURCE_ID, "allowBlobPublicAccess": value})
    assert finding.severity == Severity.INFO
    assert finding.observed == value


def test_public_access_missing_name_falls_back_to_placeholders():
    [finding] = check_public_access({"id": RESOURCE_ID, "allowBlobPublicAccess": True})
    assert "<name>" in finding.remediation
    assert "<rg>" in finding.remediation


def test_public_access_missing_id_raises():
    with pytest.raises(KeyError):
        check_public_access({"allowBlobPublicAccess": True})


# ---HTTPS ONLY CHECK TESTS----------------------------------------------------


def test_https_only_remediation_names_the_resource(flawed_storage):
    [finding] = check_https_only(flawed_storage)
    assert flawed_storage["name"] in finding.remediation
    assert flawed_storage["resourceGroup"] in finding.remediation
    assert "<" not in finding.remediation  # no placeholders left


# --- edge cases, built in memory ------------------------------------------------


def test_https_only_explicit_true_is_clean():
    assert check_https_only({"id": RESOURCE_ID, "enableHttpsTrafficOnly": True}) == []


@pytest.mark.parametrize(
    "resource",
    [
        {"id": RESOURCE_ID, "enableHttpsTrafficOnly": None},
        {"id": RESOURCE_ID},
    ],
    ids=["null", "missing"],
)
def test_https_only_null_or_missing_is_info(resource):
    [finding] = check_https_only(resource)
    assert finding.severity == Severity.INFO
    assert finding.resource_id == RESOURCE_ID
    assert finding.observed is None


@pytest.mark.parametrize(
    "value", ["true", "false", "True", "False", 1, 0, "1", "0", [], {}], ids=repr
)
def test_https_only_unexpected_value_is_never_treated_as_secure(value):
    [finding] = check_https_only({"id": RESOURCE_ID, "enableHttpsTrafficOnly": value})
    assert finding.severity == Severity.INFO
    assert finding.observed == value


def test_https_only_missing_name_falls_back_to_placeholders():
    [finding] = check_https_only({"id": RESOURCE_ID, "enableHttpsTrafficOnly": False})
    assert "<name>" in finding.remediation
    assert "<rg>" in finding.remediation


def test_https_only_missing_id_raises():
    with pytest.raises(KeyError):
        check_https_only({"enableHttpsTrafficOnly": False})
