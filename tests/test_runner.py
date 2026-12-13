import pytest

from scanner.runner import run

# --- the lab's contract: everything scanned, none skipped, no errors ---------


def test_run(all_fixtures):
    report = run(all_fixtures)
    assert report.scanned == 6
    assert report.skipped == 0
    assert report.errors == []
    assert sorted(f.check_id for f in report.findings) == sorted(
        ["NSG-001", "NSG-001", "KV-001", "STG-001", "STG-002"]
    )


# --- edge cases, built in memory ------------------------------------------------


def test_error_in_one_resource_does_not_stop_the_scan(flawed_storage):
    broken = {"type": "Microsoft.Storage/storageAccounts"}  # no id -> KeyError
    report = run([broken, flawed_storage])
    assert report.scanned == 2
    [error] = report.errors
    assert error.resource_id is None
    assert error.check == "check_storage"
    assert error.error == "KeyError"
    assert sorted(f.check_id for f in report.findings) == ["STG-001", "STG-002"]


@pytest.mark.parametrize(
    "resource",
    [{"type": "Microsoft.Foo/bars"}, {"type": None}, {"type": ""}, {}, "not a dict"],
    ids=["unknown", "null", "empty", "missing", "not_a_dict"],
)
def test_unrecognised_resource_is_skipped(resource):
    report = run([resource])
    assert report.skipped == 1
    assert report.scanned == 0
    assert report.findings == []
    assert report.errors == []
