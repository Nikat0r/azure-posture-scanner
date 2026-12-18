import pytest

from scanner.collector import AzError, collect

NO_RESOURCES = {
    "account show": {},
    "storage account list": [],
    "keyvault list": [],
    "network nsg list": [],
}
SHOW_KV1 = "keyvault show --name kv1 --resource-group rg1"
SHOW_KV2 = "keyvault show --name kv2 --resource-group rg1"


def make_runner(responses):
    """Build a fake az. An AzError in responses is raised instead of returned."""
    calls = []

    def runner(args):
        command = " ".join(args)
        calls.append(command)
        response = (NO_RESOURCES | responses)[command]
        if isinstance(response, Exception):
            raise response
        return response

    return runner, calls


def test_show_only_when_needed():
    runner, calls = make_runner(
        {
            "storage account list": [{"name": "st1", "resourceGroup": "rg1"}],
            "keyvault list": [{"name": "kv1", "resourceGroup": "rg1"}],
            SHOW_KV1: {"name": "kv1", "properties": {}},
        }
    )

    resources, errors = collect(runner)

    assert [c for c in calls if " show --name" in c] == [SHOW_KV1]
    assert resources == [
        {"name": "st1", "resourceGroup": "rg1"},
        {"name": "kv1", "properties": {}},
    ]
    assert errors == []


def test_show_fail():
    runner, _ = make_runner(
        {
            "keyvault list": [
                {"name": "kv1", "resourceGroup": "rg1"},
                {"name": "kv2", "resourceGroup": "rg1"},
            ],
            SHOW_KV1: AzError("access denied"),
            SHOW_KV2: {"name": "kv2", "properties": {}},
        }
    )
    resources, errors = collect(runner)

    assert resources == [{"name": "kv2", "properties": {}}]
    assert len(errors) == 1
    assert errors[0].check == "az show"
    assert errors[0].error_message == "access denied"


def test_list_fail():
    runner, _ = make_runner(
        {
            "storage account list": AzError("access denied"),
            "network nsg list": [{"name": "nsg1", "securityRules": []}],
        }
    )
    resources, errors = collect(runner)

    assert resources == [{"name": "nsg1", "securityRules": []}]
    assert len(errors) == 1
    assert errors[0].type == "storage account"


def test_not_logged_in():
    runner, calls = make_runner(
        {
            "account show": AzError("not logged in"),
        }
    )
    with pytest.raises(AzError):
        collect(runner)
    assert calls == ["account show"]
