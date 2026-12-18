from pathlib import Path

import pytest

from scanner.loader import load_json
from scanner.models import Finding, Report

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def flawed_storage():
    return load_json(FIXTURES / "storage_account_flawed.json")


@pytest.fixture
def secure_storage():
    return load_json(FIXTURES / "storage_account_secure.json")


@pytest.fixture
def flawed_key_vault():
    return load_json(FIXTURES / "key_vault_flawed.json")


@pytest.fixture
def secure_key_vault():
    return load_json(FIXTURES / "key_vault_secure.json")


@pytest.fixture
def flawed_nsg():
    return load_json(FIXTURES / "nsg_flawed.json")


@pytest.fixture
def secure_nsg():
    return load_json(FIXTURES / "nsg_secure.json")


@pytest.fixture
def all_fixtures(
    flawed_storage,
    secure_storage,
    flawed_key_vault,
    secure_key_vault,
    flawed_nsg,
    secure_nsg,
):
    return [
        flawed_storage,
        secure_storage,
        flawed_key_vault,
        secure_key_vault,
        flawed_nsg,
        secure_nsg,
    ]


def make_finding(severity, check_id="TEST-001", resource_id="r"):
    return Finding(
        check_id=check_id,
        title="t",
        severity=severity,
        resource_id=resource_id,
        observed=None,
        remediation="fix",
        prevention="prevent",
    )


def build_report(findings, scanned=None, skipped=0):
    return Report(
        scanned=len(findings) if scanned is None else scanned,
        skipped=skipped,
        findings=findings,
        errors=[],
    )
