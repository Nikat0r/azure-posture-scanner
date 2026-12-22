from pathlib import Path

import pytest

from scanner.cli import main


@pytest.mark.parametrize("fmt", ["json", "md"])
def test_snapshots(fmt, tmp_path):
    output_path = tmp_path / "writefile"
    code = main(
        [
            "--input",
            str(Path(__file__).parent / "fixtures"),
            "--output",
            str(output_path),
            "--format",
            fmt,
        ]
    )
    assert code == 1
    generated = output_path.read_text(encoding="utf-8")
    expected = (
        Path(__file__).parent.parent / "examples" / f"sample-report.{fmt}"
    ).read_text(encoding="utf-8")

    assert generated == expected, (
        "sample is out of date: regenerate it (see terraform/README.md) and review git diff"
    )
