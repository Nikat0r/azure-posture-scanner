import json
import shutil
import subprocess
from collections.abc import Callable
from typing import Any

from scanner.models import Error

# (command, needs_show): `az keyvault list` returns null properties
AZ_COMMANDS = [
    (["storage", "account"], False),
    (["keyvault"], True),
    (["network", "nsg"], False),
]

AzRunner = Callable[[list[str]], Any]


class AzError(Exception):
    """An az command could not run or returned unusable output."""


def run_az(args: list[str]) -> Any:
    """Run one az command and return its parsed JSON. Raises AzError."""
    az = shutil.which("az")
    if not az:
        raise AzError("Azure CLI (az) is not installed or not on PATH")

    command = f"az {' '.join(args)}"
    try:
        result = subprocess.run(
            [az, *args, "-o", "json"], check=True, capture_output=True, text=True
        )
        return json.loads(result.stdout)
    except subprocess.CalledProcessError as e:
        raise AzError(f"{command} failed: {e.stderr.strip()}") from e
    except ValueError as e:
        raise AzError(f"{command} returned invalid JSON: {e}") from e


def collect(runner: AzRunner = run_az) -> tuple[list[Any], list[Error]]:
    """List each supported type, and show each resource where list is incomplete.

    Failed commands are returned as errors, so the rest still get scanned.
    Raises AzError if az is missing or not logged in."""

    # Cheap command to check if logged in, failure here prevents all the failures in the loop, caught by main
    runner(["account", "show"])

    resources = []
    errors = []
    for command, needs_show in AZ_COMMANDS:
        try:
            type_resource_list = runner([*command, "list"])
        except AzError as e:
            errors.append(
                Error(
                    resource_id=None,
                    type=" ".join(command),
                    check="az list",
                    error=type(e).__name__,
                    error_message=str(e),
                )
            )
            continue
        if not needs_show:
            resources.extend(type_resource_list)
            continue
        for resource in type_resource_list:
            try:
                resources.append(
                    runner(
                        [
                            *command,
                            "show",
                            "--name",
                            resource["name"],
                            "--resource-group",
                            resource["resourceGroup"],
                        ]
                    )
                )
            except AzError as e:
                errors.append(
                    Error(
                        resource_id=resource.get("id"),
                        type=" ".join(command),
                        check="az show",
                        error=type(e).__name__,
                        error_message=str(e),
                    )
                )
    return resources, errors
