# Azure security scan

Scanned: 6 - Skipped: 0 - Errors: 0

## Summary

| Severity | Count |
|---|---|
| critical | 0 |
| high | 2 |
| medium | 3 |
| low | 0 |
| info | 0 |

## Findings

| Severity | Check | Resource | CIS |
|---|---|---|---|
| high | NSG-001 | AllowUnrestrictedRDP | 7.1.5, 7.1.1 |
| high | NSG-001 | AllowUnrestrictedSSH | 7.1.5, 7.1.1 |
| medium | KV-001 | kvflawp0deh1 | 8.3.8 |
| medium | STG-001 | stflawp0deh1 | 9.2.5 |
| medium | STG-002 | stflawp0deh1 | 9.2.3 |

## Details

### NSG-001 - AllowUnrestrictedRDP

**Network security group contains insecure rules** (high)

Resource: `/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/myresources/providers/Microsoft.Network/networkSecurityGroups/nsgflawp0deh1/securityRules/AllowUnrestrictedRDP`

Observed:

```json
{
  "rule_name": "AllowUnrestrictedRDP",
  "sources": [
    "*"
  ],
  "ports": [
    "3389"
  ]
}
```

**Fix:** `Restrict the source to trusted addresses: az network nsg rule update --resource-group myresources --nsg-name nsgflawp0deh1 --name AllowUnrestrictedRDP --source-address-prefixes <trusted-ip>/32 (or remove it: az network nsg rule delete --resource-group myresources --nsg-name nsgflawp0deh1 --name AllowUnrestrictedRDP)`

**Prevent:** Never use `*`, `Internet`, `Any` or `0.0.0.0/0` as `source_address_prefix` on rules that allow SSH (22) or RDP (3389). Reach VMs through Azure Bastion or Just-In-Time VM access instead, and enforce it with a CI scan or Azure Policy.

**CIS:** 7.1.5 Ensure that SSH Access from the Internet is Evaluated and Restricted (Automated), 7.1.1 Ensure that RDP Access from the Internet is Evaluated and Restricted (Automated)

### NSG-001 - AllowUnrestrictedSSH

**Network security group contains insecure rules** (high)

Resource: `/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/myresources/providers/Microsoft.Network/networkSecurityGroups/nsgflawp0deh1/securityRules/AllowUnrestrictedSSH`

Observed:

```json
{
  "rule_name": "AllowUnrestrictedSSH",
  "sources": [
    "*"
  ],
  "ports": [
    "22"
  ]
}
```

**Fix:** `Restrict the source to trusted addresses: az network nsg rule update --resource-group myresources --nsg-name nsgflawp0deh1 --name AllowUnrestrictedSSH --source-address-prefixes <trusted-ip>/32 (or remove it: az network nsg rule delete --resource-group myresources --nsg-name nsgflawp0deh1 --name AllowUnrestrictedSSH)`

**Prevent:** Never use `*`, `Internet`, `Any` or `0.0.0.0/0` as `source_address_prefix` on rules that allow SSH (22) or RDP (3389). Reach VMs through Azure Bastion or Just-In-Time VM access instead, and enforce it with a CI scan or Azure Policy.

**CIS:** 7.1.5 Ensure that SSH Access from the Internet is Evaluated and Restricted (Automated), 7.1.1 Ensure that RDP Access from the Internet is Evaluated and Restricted (Automated)

### KV-001 - kvflawp0deh1

**Key vault does not have purge protection enabled** (medium)

Resource: `/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/myresources/providers/Microsoft.KeyVault/vaults/kvflawp0deh1`

Observed:

`null`

**Fix:** `az keyvault update --name kvflawp0deh1 --resource-group myresources --enable-purge-protection true`

**Prevent:** Set `purge_protection_enabled = true` explicitly in every key vault block, and enforce it with a CI scan or Azure Policy.

**CIS:** 8.3.8 Ensure 'Purge protection' is Set to 'Enabled' (Automated)

### STG-001 - stflawp0deh1

**Storage account allows public blob access** (medium)

Resource: `/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/myresources/providers/Microsoft.Storage/storageAccounts/stflawp0deh1`

Observed:

`true`

**Fix:** `az storage account update --name stflawp0deh1 --resource-group myresources --allow-blob-public-access false`

**Prevent:** Set `allow_nested_items_to_be_public = false` explicitly in every storage block, and enforce it with a CI scan or Azure Policy.

**CIS:** 9.2.5 Ensure that 'Allow Blob anonymous access' is Set to 'Disabled' (Automated)

### STG-002 - stflawp0deh1

**Storage account allows insecure HTTP traffic** (medium)

Resource: `/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/myresources/providers/Microsoft.Storage/storageAccounts/stflawp0deh1`

Observed:

`false`

**Fix:** `az storage account update --name stflawp0deh1 --resource-group myresources --https-only true`

**Prevent:** Set `https_traffic_only_enabled = true` explicitly in every storage block, and enforce it with a CI scan or Azure Policy.

**CIS:** 9.2.3 Ensure that 'Secure transfer required' is Set to 'Enabled' (Automated)

## Known limits

- Covers three resource types (storage accounts, key vaults, network security groups) and four checks. Anything else in the subscription is not assessed.
- Reads configuration only, as `az` reports it. It does not see activity, data or what is actually reachable.
- NSG-001 judges each rule on its own: it ignores rule priority, so a higher-priority deny rule does not clear a finding, and it does not check whether the NSG is attached to anything.
- NSG-001 detects only `*`, `Internet`, `Any`, `0.0.0.0/0` and `::/0` as internet sources. Wide ranges such as `0.0.0.0/1` are missed, and so is RDP over UDP 3389.
- CIS references point to one benchmark version; control numbers change between versions.
