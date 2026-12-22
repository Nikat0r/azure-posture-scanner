# Azure Posture Scanner Lab

A small, deliberately vulnerable Azure environment, deployed with Terraform, that serves as the test bed for a Python scanner of common Azure misconfigurations.

> **Warning:** this lab intentionally contains insecure resources. Never store real data in it, never attach the network security groups to real machines, and destroy it when you are finished.

**Status:** the lab is complete, and the scanner flags every flaw in it (see `examples/sample-report.md`).

## What the lab deploys

Three resource types, each deployed as a pair of **twins**: one insecure ("flawed"), one correctly configured ("secure"). That is six resources, plus a resource group and a random suffix that keeps globally unique names from colliding.

| Type | Setting (Terraform argument) | Flawed twin | Secure twin | Field the scanner reads |
|---|---|---|---|---|
| Storage account (`stflaw…` / `stsecure…`) | `allow_nested_items_to_be_public` | `true` | `false` | `allowBlobPublicAccess` |
| Storage account (`stflaw…` / `stsecure…`) | `https_traffic_only_enabled` | `false` | `true` | `enableHttpsTrafficOnly` |
| Key Vault (`kvflaw…` / `kvsecure…`) | `purge_protection_enabled` | `false` | `true` | `enablePurgeProtection` |
| Network security group (`nsgflaw…` / `nsgsecure…`) | inbound SSH (22) and RDP (3389) rules, `source_address_prefix` | both allow `*` (the whole internet) | SSH only, from `203.0.113.10/32`, a documentation-range address | `securityRules[].sourceAddressPrefix` |

The flawed storage account carries two flaws, and the flawed NSG two insecure rules, so a scan of the lab gives five findings.

**The lab's contract:** the scanner must flag every flaw in the flawed twins and report nothing for the secure twins.

### Why each flaw matters

- **Storage account, public blob access:** with public blob access allowed, any container in the account can be made readable by anyone, with no authentication. Disabling it at account level overrides container settings.
- **Storage account, HTTPS only:** with HTTPS-only disabled, the account accepts plain HTTP, so data and the credentials in requests (such as SAS tokens) can be read or altered by anyone on the network path.
- **Key Vault:** without purge protection, a deleted vault (or its secrets and keys) can be permanently purged immediately, so a mistake or an attacker can destroy keys irrecoverably. With it, deleted items stay recoverable for the retention period.
- **Network security group:** inbound allow rules for SSH (TCP 22) and RDP (TCP 3389) from any source expose both ports to the entire internet, where they are continuously scanned and brute-forced. The secure twin allows SSH from a single address only.

## Fixtures

`tests/fixtures/` holds the real output of `az storage account show`, `az keyvault show` and `az network nsg show` for each of the six resources, captured from this deployed lab. The subscription and tenant IDs are replaced with the all-zero GUID by `scripts/id_obfuscation.ps1`. The scanner's tests run against these files, so they need no Azure access.

`examples/sample-report.md` and `examples/sample-report.json` are the scanner's reports on these fixtures. A live scan of the lab (`python -m scanner --live`) gave the same JSON report byte for byte, once redacted with the same script. Generating the samples from the fixtures means anyone can reproduce them without an Azure account.

The samples are also snapshots: `tests/test_examples.py` regenerates both reports and fails if either differs from the committed file. After a change to the checks or reporters, regenerate them and review `git diff examples` before committing:

```powershell
python -m scanner --input tests/fixtures --format md --output examples/sample-report.md
python -m scanner --input tests/fixtures --format json --output examples/sample-report.json
```

Both commands exit with code 1, because the lab's flaws are findings.

## Reproduce it yourself

### Prerequisites

- An Azure subscription (a free account is enough)
- [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli), signed in with `az login`
- [Terraform](https://developer.hashicorp.com/terraform/install) 1.0 or newer (tested with 1.17.2)
- The subscription ID exposed to Terraform:

```powershell
# PowerShell
$env:ARM_SUBSCRIPTION_ID = (az account show --query id -o tsv)
```

```bash
# bash
export ARM_SUBSCRIPTION_ID=$(az account show --query id -o tsv)
```

### Deploy

```powershell
cd terraform
terraform init
terraform plan
terraform apply
```

Adjust the `location` variable to a region and tier available to your subscription.

### Troubleshooting

- **`RequestDisallowedByAzure` ("region is currently not accepting new customers"):** the region is closed to your subscription. Set `location` to a different region and re-run.
- **Key Vault creation fails with "no such host":** the vault's DNS name had not propagated when Terraform checked. Flush your DNS cache and retry. If Terraform then reports the vault as tainted, run `terraform untaint azurerm_key_vault.<name>` and plan again.

## Cost and cleanup

No virtual machines are deployed and no data is stored, so the cost is a few cents. Destroy the lab when you are done:

```powershell
terraform destroy
```

**Key Vault note:** the secure vault has purge protection enabled, which cannot be turned off. After `terraform destroy` it is soft-deleted and keeps its name for the 7-day retention period. This is harmless because the name suffix is random on every new deployment.