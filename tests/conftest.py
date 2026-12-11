from pathlib import Path

import pytest

from scanner.loader import load_json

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
