from scanner.benchmarks import BENCHMARKS
from scanner.runner import run


def test_every_check_maps_to_controls(all_fixtures):
    # test depends on the lab triggering every check
    report = run(all_fixtures)
    check_ids = {f.check_id for f in report.findings}
    assert check_ids == BENCHMARKS.keys()
    assert [] not in BENCHMARKS.values()
