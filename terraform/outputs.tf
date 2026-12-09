output "flawed_storage_account_name" {
  value       = azurerm_storage_account.lab_flawed.name
  description = "The name of the flawed storage account."
}

output "secure_storage_account_name" {
  value       = azurerm_storage_account.lab_secure.name
  description = "The name of the secure storage account."
}

output "flawed_nsg_name" {
  value       = azurerm_network_security_group.lab_flawed.name
  description = "The name of the flawed network security group."
}

output "secure_nsg_name" {
  value       = azurerm_network_security_group.lab_secure.name
  description = "The name of the secure network security group."
}

output "flawed_key_vault_name" {
  value       = azurerm_key_vault.lab_flawed.name
  description = "The name of the flawed key vault."
}

output "secure_key_vault_name" {
  value       = azurerm_key_vault.lab_secure.name
  description = "The name of the secure key vault."
}

output "random_suffix" {
  value       = random_string.suffix.result
  description = "The random suffix used for resource names."
}

output "resource_group_name" {
  value       = azurerm_resource_group.lab.name
  description = "The name of the resource group."
}