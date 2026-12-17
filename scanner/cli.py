import argparse
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

from scanner.loader import load_json
from scanner.models import Error, Report, Severity
from scanner.reporters.json_report import report_to_json
from scanner.runner import run

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_SCAN_FAILED = 2  # argparse also exits with 2 on bad arguments


def load_resources(path: Path) -> tuple[list[Any], list[Error]]:
    """Load every resource from a JSON file or a directory of JSON files.

    Files that can't be read or parsed are returned as errors, so the rest
    still get scanned. Raises ValueError if the path isn't a .json file or a
    directory does not contain any."""
    if path.is_dir():
        files = sorted(path.glob("*.json"))
        if not files:
            raise ValueError(f"{path} contains no .json files")
    elif path.suffix.lower() == ".json":
        files = [path]
    else:
        raise ValueError(f"{path} is not a .json file")

    resources = []
    errors = []
    for file in files:
        try:
            data = load_json(file)
        except (OSError, ValueError) as e:
            errors.append(
                Error(
                    resource_id=None,
                    type="file",
                    check="load_json",
                    error=type(e).__name__,
                    error_message=f"{file}: {e}",
                )
            )
            continue
        resources.extend(data if isinstance(data, list) else [data])
    return resources, errors


def write_report(text: str, output: Path | None) -> None:
    """Write to the output file, creating its parent folders, or to stdout."""
    if output is None:
        print(text)
        return
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(text, encoding="utf-8")


def exit_code(report: Report) -> int:
    """Scan errors take priority over findings; LOW and INFO don't fail a scan."""
    if report.errors or report.scanned == 0:
        return EXIT_SCAN_FAILED
    if any(f.severity not in (Severity.LOW, Severity.INFO) for f in report.findings):
        return EXIT_FINDINGS
    return EXIT_CLEAN


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="scanner", description="Scan Azure resources for misconfigurations."
    )
    parser.add_argument(
        "--input", type=Path, required=True, help="JSON file or directory of JSON files"
    )
    parser.add_argument(
        "--output", type=Path, help="write the report here instead of stdout"
    )
    args = parser.parse_args(argv)

    if not args.input.exists():
        print(f"error: input not found: {args.input}", file=sys.stderr)
        return EXIT_SCAN_FAILED

    try:
        resources, load_errors = load_resources(args.input)
    except (OSError, ValueError) as e:
        print(f"error: cannot load input: {e}", file=sys.stderr)
        return EXIT_SCAN_FAILED

    for error in load_errors:
        print(f"error: cannot load {error.error_message}", file=sys.stderr)

    report = run(resources)
    report = replace(report, errors=load_errors + report.errors)

    if report.scanned == 0 and not report.errors:
        print("error: no supported resources found in input", file=sys.stderr)
    try:
        write_report(report_to_json(report), args.output)
    except OSError as e:
        print(f"error: cannot write report: {e}", file=sys.stderr)
        return EXIT_SCAN_FAILED

    return exit_code(report)
