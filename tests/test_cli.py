import json
from dataclasses import asdict

import pytest

from scanner.cli import AzError, exit_code, main
from scanner.loader import load_json
from scanner.models import Error, Report, Severity
from tests.conftest import build_report, make_finding

# --------- INPUT TESTS ------------------------------------------------------/


def test_list_file_is_scanned(tmp_path, capsys, flawed_nsg):
    path = tmp_path / "all.json"
    path.write_text(json.dumps([flawed_nsg]), encoding="utf-8")
    assert main(["--input", str(path)]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["scanned"] == 1


def test_input_without_value_exits_two():
    with pytest.raises(SystemExit) as exc:
        main(["--input"])
    assert exc.value.code == 2


def test_missing_path_returns_two(tmp_path, capsys):
    assert main(["--input", str(tmp_path / "missing.json")]) == 2
    assert "input not found" in capsys.readouterr().err


def test_exit_code_secure_fixture(tmp_path, capsys, secure_key_vault):
    path = tmp_path / "secure.json"
    path.write_text(json.dumps([secure_key_vault]), encoding="utf-8")
    assert main(["--input", str(path)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["scanned"] == 1
    assert len(report["findings"]) == 0


def test_lone_malformed_file(tmp_path, capsys):
    file = tmp_path / "broken.json"
    file.write_text("BAD TEXT, NOT JSON", encoding="utf-8")
    assert main(["--input", str(file)]) == 2
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert report["scanned"] == 0
    assert len(report["findings"]) == 0
    assert str(file) in report["errors"][0]["error_message"]
    assert "broken.json" in captured.err


def test_mixed_dir_files(tmp_path, capsys, flawed_nsg):
    file1 = tmp_path / "working.json"
    file2 = tmp_path / "broken.json"
    file1.write_text(json.dumps([flawed_nsg]), encoding="utf-8")
    file2.write_text("BAD TEXT, NOT JSON", encoding="utf-8")
    assert main(["--input", str(tmp_path)]) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["scanned"] == 1
    assert len(report["findings"]) == 2
    assert str(file2) in report["errors"][0]["error_message"]


def test_valid_empty_json_returns_two(tmp_path, capsys):
    file = tmp_path / "empty.json"
    file.write_text(json.dumps([]), encoding="utf-8")
    assert main(["--input", str(file)]) == 2
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert report["scanned"] == 0
    assert len(report["findings"]) == 0
    assert len(report["errors"]) == 0
    assert "no supported resources" in captured.err


def test_output(tmp_path, flawed_nsg):
    input_path = tmp_path / "1.json"
    output_path = tmp_path / "writefile"
    input_path.write_text(json.dumps([flawed_nsg]), encoding="utf-8")
    assert main(["--input", str(input_path), "--output", str(output_path)]) == 1
    report = load_json(output_path)
    assert report["scanned"] == 1
    assert len(report["findings"]) == 2


# --------- MD FORMAT TESTS -------------------------------------------------/


def test_format_md(tmp_path, flawed_nsg, capsys):
    input_path = tmp_path / "1.json"
    input_path.write_text(json.dumps([flawed_nsg]), encoding="utf-8")
    assert main(["--input", str(input_path), "--format", "md"]) == 1
    report = capsys.readouterr().out
    assert report.startswith("# Azure security scan")


def test_malformed_format_md(tmp_path, flawed_nsg, capsys):
    input_path = tmp_path / "1.json"
    input_path.write_text(json.dumps([flawed_nsg]), encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        main(["--input", str(input_path), "--format", "markdown"])
    assert exc.value.code == 2
    assert "invalid choice" in capsys.readouterr().err


def test_no_format_md_defaults_to_json(tmp_path, flawed_nsg, capsys):
    input_path = tmp_path / "1.json"
    input_path.write_text(json.dumps([flawed_nsg]), encoding="utf-8")
    assert main(["--input", str(input_path)]) == 1
    assert "summary" in json.loads(capsys.readouterr().out)


def test_output_with_md(tmp_path, flawed_nsg, capsys):
    input_path = tmp_path / "1.json"
    output_path = tmp_path / "writefile"
    input_path.write_text(json.dumps([flawed_nsg]), encoding="utf-8")
    assert (
        main(
            ["--input", str(input_path), "--output", str(output_path), "--format", "md"]
        )
        == 1
    )
    data = output_path.read_bytes()
    assert b"\r\n" not in data
    assert data.startswith(b"# Azure security scan")


@pytest.mark.parametrize("fmt", ["json", "md"])
def test_output_ends_with_one_newline(tmp_path, flawed_nsg, capsys, fmt):
    input_path = tmp_path / "1.json"
    output_path = tmp_path / "writefile"
    input_path.write_text(json.dumps([flawed_nsg]), encoding="utf-8")
    assert (
        main(
            ["--input", str(input_path), "--output", str(output_path), "--format", fmt]
        )
        == 1
    )
    assert main(["--input", str(input_path), "--format", fmt]) == 1
    assert all(
        data.endswith(b"\n") and not data.endswith(b"\n\n")
        for data in [capsys.readouterr().out.encode("utf-8"), output_path.read_bytes()]
    )


# --------- LIVE TESTS ------------------------------------------------------/


def test_end_to_end_stdout(capsys, flawed_nsg):
    assert main(["--live"], collector=lambda: ([flawed_nsg], [])) == 1
    report = json.loads(capsys.readouterr().out)
    assert len(report["findings"]) == 2
    assert report["errors"] == []


def test_end_to_end_collection_errors(secure_nsg, capsys):
    sample_error = Error(
        resource_id="",
        type="",
        check="",
        error="sample_exc",
        error_message="sample_error_msg",
    )
    assert (
        main(
            ["--live"],
            collector=lambda: (
                [secure_nsg],
                [sample_error],
            ),
        )
        == 2
    )
    report = json.loads(capsys.readouterr().out)
    assert report["scanned"] == 1
    assert report["errors"] == [asdict(sample_error)]


def error_raiser():
    raise AzError("not logged in")


def test_not_logged_in(capsys):
    assert main(["--live"], error_raiser) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "cannot collect from Azure" in captured.err


def test_input_never_calls_collector(capsys, tmp_path, flawed_nsg):
    path = tmp_path / "temp.json"
    path.write_text(json.dumps([flawed_nsg]), encoding="utf-8")
    assert main(["--input", str(path)], error_raiser) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["scanned"] == 1


@pytest.mark.parametrize(
    "flags, message",
    [
        ([], "one of the arguments --input --live is required"),
        (["--input", "test.json", "--live"], "not allowed with argument"),
    ],
    ids=["neither", "both"],
)
def test_live_and_input_flags(flags, message, capsys):
    with pytest.raises(SystemExit) as exc:
        main(flags)
    assert exc.value.code == 2
    assert message in capsys.readouterr().err


# --------- EXITCODE TESTS ------------------------------------------------------/


def test_errors_and_medium_finding_in_report():
    report = Report(
        scanned=1,
        skipped=1,
        findings=[make_finding(Severity.MEDIUM)],
        errors=[
            Error(
                resource_id="r",
                type="r",
                check="TEST-001",
                error="sample_exc",
                error_message="sample_error_msg",
            )
        ],
    )
    assert exit_code(report) == 2


@pytest.mark.parametrize(
    "severities, expected",
    [
        ([Severity.INFO, Severity.MEDIUM, Severity.CRITICAL], 1),
        ([Severity.MEDIUM, Severity.MEDIUM, Severity.HIGH], 1),
        ([Severity.INFO, Severity.INFO, Severity.LOW], 0),
    ],
    ids=["1 mix", "medium+", "low/info only"],
)
def test_exitcode(severities, expected):
    report = build_report([make_finding(s) for s in severities])
    assert exit_code(report) == expected
