# Azure Posture Scanner

[![CI](https://github.com/Nikat0r/azure-posture-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Nikat0r/azure-posture-scanner/actions/workflows/ci.yml)

A read-only Python scanner that checks an Azure subscription for common security misconfigurations in storage accounts, key vaults and network security groups, and maps each finding to the CIS Microsoft Azure Foundations Benchmark. It ships with a Terraform lab of deliberately flawed resources to test against.

It is deliberately small: four checks, each tested against real Azure output, with reports that say plainly what they don't cover.

## What a report looks like

This is the scan of the lab ([full report](examples/sample-report.md), [JSON version](examples/sample-report.json)):

| Severity | Check | Resource | CIS |
|---|---|---|---|
| high | NSG-001 | AllowUnrestrictedRDP | 7.1.5, 7.1.1 |
| high | NSG-001 | AllowUnrestrictedSSH | 7.1.5, 7.1.1 |
| medium | KV-001 | kvflawp0deh1 | 8.3.8 |
| medium | STG-001 | stflawp0deh1 | 9.2.5 |
| medium | STG-002 | stflawp0deh1 | 9.2.3 |

Each finding in the full report gives the value observed, a ready-to-run `az` command to fix it, how to prevent it in Terraform, and the CIS control text.

## What it checks

| Check | Resource | Flags | Severity | CIS 7.0.0 |
|---|---|---|---|---|
| STG-001 | Storage account | Public (anonymous) blob access allowed | Medium | 9.2.5 |
| STG-002 | Storage account | Plain HTTP accepted (`enableHttpsTrafficOnly` off) | Medium | 9.2.3 |
| KV-001 | Key vault | Purge protection not enabled | Medium | 8.3.8 |
| NSG-001 | Network security group | Inbound rule allowing SSH (22) or RDP (3389) from the internet | High | 7.1.5, 7.1.1 |

Why each one matters:

- **STG-001:** with anonymous access allowed, one misconfigured container makes its blobs readable by anyone, without authentication.
- **STG-002:** over plain HTTP, data and the credentials in requests, such as SAS tokens, can be read or altered by anyone on the network path.
- **KV-001:** without purge protection, a deleted vault or key can be destroyed permanently at once, by mistake or by an attacker with admin rights.
- **NSG-001:** SSH and RDP open to the internet are scanned and brute-forced continuously; it is one of the most common ways into cloud VMs.

When a setting has a value the check doesn't recognise, it reports an INFO finding ("unverified") rather than assuming the resource is secure.

## Quick start

Requires Python 3.11 or newer. The scanner uses only the standard library, so there is nothing to install.

```powershell
git clone https://github.com/Nikat0r/azure-posture-scanner.git
cd azure-posture-scanner
```

**Without Azure:** scan the lab's captured output, included in the repository.

```powershell
python -m scanner --input tests/fixtures --format md
```

**Against your subscription:** install the [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli) and sign in with `az login`. The scanner reads the subscription `az` currently has selected (`az account show`); the Reader role is enough.

```powershell
python -m scanner --live --format md --output report.md
```

| Option | Meaning |
|---|---|
| `--input PATH` | Scan a JSON file, or every `.json` file in a folder, as produced by `az ... show` |
| `--live` | Scan the signed-in subscription through the Azure CLI |
| `--format json\|md` | Report format (default: `json`) |
| `--output FILE` | Write the report to a file instead of stdout |

The report goes to stdout and messages to stderr, so the report can be piped or redirected safely. The exit code says how the scan went, so it can fail a CI pipeline:

| Exit code | Meaning |
|---|---|
| 0 | Scan complete, no findings above LOW |
| 1 | Scan complete, at least one MEDIUM, HIGH or CRITICAL finding |
| 2 | Scan incomplete: a file or `az` command failed, nothing could be scanned, or the arguments were invalid |

Exit code 2 takes priority over 1: a report with errors is incomplete, so a clean-looking result must not pass.

## How it works

```mermaid
flowchart LR
    A["--input: JSON files"] --> L["loader"]
    B["--live: az list / show"] --> C["collector"]
    L --> R["runner"]
    C --> R
    R -->|"by resource type"| K["checks"]
    K --> F["Report: findings + errors"]
    F --> J["JSON reporter"]
    F --> M["Markdown reporter"]
    F --> E["exit code"]
```

1. **Load:** resources come from JSON files, or from the Azure CLI. The collector runs `az ... list` for each supported type, and `az ... show` for key vaults, because `list` returns their properties as `null`.
2. **Run:** the runner sends each resource to the checks for its type and skips types it doesn't support. A check that crashes on one resource is recorded as an error, and the scan goes on.
3. **Report:** findings are sorted by severity, check and resource, and written as JSON or Markdown, with a known-limits section at the end of every Markdown report.

| Path | Contents |
|---|---|
| [scanner/checks/](scanner/checks/) | One module per resource type; each check is a pure function from a resource dict to a list of findings |
| [scanner/collector.py](scanner/collector.py) | Runs the Azure CLI and turns its failures into errors |
| [scanner/benchmarks.py](scanner/benchmarks.py) | Check-to-CIS-control mapping |
| [scanner/reporters/](scanner/reporters/) | JSON and Markdown output |
| [terraform/](terraform/) | The test lab |
| [tests/](tests/) | Tests, and the lab's captured `az` output in `tests/fixtures/` |

## Engineering decisions

- **Fails closed.** A missing or unexpected value never counts as secure. It is either a finding or an INFO "unverified" finding, and a file or command that fails is an error in the report, which forces exit code 2.
- **Partial failure doesn't hide results.** One unreadable file or failed `az` command is recorded, and everything else is still scanned and reported.
- **Exit codes designed for CI.** Distinct codes for "findings" and "scan incomplete" let a pipeline tell a real problem from a broken scan.
- **Deterministic output.** Findings are always in the same order, and files always use LF line endings. The same input gives a byte-identical report on any machine, so reports can be compared with `diff` and tested as snapshots.
- **Tested without Azure.** The checks are tested against real `az` output captured from the lab. The collector receives the function that runs `az` as a parameter, so the tests pass in a fake that returns canned output and records the commands, with no subprocess and no account.
- **Snapshot tests.** The sample reports are regenerated in the test suite and compared with the committed files, so any change to the output shows up as a failing test and a reviewable diff.
- **Read-only and least privilege.** The scanner only runs `az account show`, `list` and `show` commands; it never changes a resource. The CI workflow's token is read-only.
- **No runtime dependencies.** Only the Python standard library, so there is nothing to install and nothing third-party to audit.

## The test lab

[terraform/](terraform/) deploys each resource type twice, once misconfigured and once secure, and the scanner must flag every flaw in the first and nothing in the second. The fixtures and sample reports come from this lab; its [README](terraform/README.md) explains how to deploy it, for a few cents, and why each flaw matters.

## Known limits

- Covers three resource types and four checks; everything else in the subscription is not assessed.
- Reads configuration only. It doesn't see activity, data or actual network reachability.
- NSG-001 judges each rule on its own: it ignores rule priority and whether the NSG is attached to anything. It recognises `*`, `Internet`, `Any`, `0.0.0.0/0` and `::/0` as the internet, so wide ranges such as `0.0.0.0/1` are missed, and so is RDP over UDP.
- CIS control numbers refer to version 7.0.0 of the benchmark and change between versions.

## Development

```powershell
pip install -r requirements-dev.txt
pytest
ruff check .
ruff format --check .
```

CI runs the same commands on Linux and Windows with Python 3.11 and 3.15, and turns warnings into test failures, so deprecations surface before they become errors.

## Roadmap

- **Cross-check against [Prowler](https://github.com/prowler-cloud/prowler):** scan the lab with an established tool and compare the results, to catch checks that are wrong in ways my own tests share.
- **`--remediate`:** apply the suggested fixes, as a dry run by default that only prints the commands, with every applied change logged.
- **Identity checks:** RBAC role assignments and Entra ID settings, such as privileged roles assigned at subscription scope.
