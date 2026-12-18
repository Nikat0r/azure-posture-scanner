# Obfuscate the subscription ID in the given file
# Usage: .\id_obfuscation.ps1 <target_file>

$target_file = $args[0]
$subscription_id = az account show --query id -o tsv
$tenant_id = az account show --query tenantId -o tsv
$dummy_guid = "00000000-0000-0000-0000-000000000000"

# Check if the target file exists and the subscription ID or tenant ID is retrieved successfully.
# and the target file contains the subscription ID and tenant ID
if ((-not $target_file) -or (-not (Test-Path $target_file))) {
	Write-Host "Target file does not exist: $target_file"
	exit 1
}
if (-not $subscription_id -or -not $tenant_id) {
	Write-Host "Could not retrieve subscription ID or tenant ID. Make sure you are logged in to Azure CLI."
	exit 1
}
if (-not (Select-String -Path $target_file -SimpleMatch $subscription_id) -and -not (Select-String -Path $target_file -SimpleMatch $tenant_id)) {
	Write-Host "Target file does not contain the subscription ID or tenant ID: $target_file"
	exit 1
}

# Replace subscription ID and tenant ID with dummy GUID
$redacted = (Get-Content -Path $target_file -Raw) -replace $subscription_id, $dummy_guid -replace $tenant_id, $dummy_guid
[IO.File]::WriteAllText((Resolve-Path $target_file), $redacted)

# Result check: Verify that the subscription ID and tenant ID have been replaced with the dummy GUID
if ((Select-String -Path $target_file -SimpleMatch $subscription_id) -or (Select-String -Path $target_file -SimpleMatch $tenant_id)) {
	Write-Host "Failed to redact subscription ID or tenant ID in $target_file"
	exit 1
} else {
	Write-Host "Successfully redacted subscription ID and tenant ID in $target_file"
}