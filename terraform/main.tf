data "azurerm_client_config" "current" {}

resource "azurerm_resource_group" "lab" {
  name     = "myresources"
  location = var.location
  tags = {
    purpose = "lab"
  }
}

resource "azurerm_key_vault" "lab_flawed" {
  name                       = "kvflaw${random_string.suffix.result}"
  location                   = azurerm_resource_group.lab.location
  resource_group_name        = azurerm_resource_group.lab.name
  tenant_id                  = data.azurerm_client_config.current.tenant_id
  sku_name                   = "standard"
  purge_protection_enabled   = false # deliberate flaw for the scanner.
  soft_delete_retention_days = 7
  tags = {
    purpose = "lab"
  }
}

resource "azurerm_key_vault" "lab_secure" {
  name                       = "kvsecure${random_string.suffix.result}"
  location                   = azurerm_resource_group.lab.location
  resource_group_name        = azurerm_resource_group.lab.name
  tenant_id                  = data.azurerm_client_config.current.tenant_id
  sku_name                   = "standard"
  purge_protection_enabled   = true
  soft_delete_retention_days = 7
  tags = {
    purpose = "lab"
  }
}

resource "azurerm_network_security_group" "lab_flawed" {
  name                = "nsgflaw${random_string.suffix.result}"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  security_rule {
    name                       = "AllowUnrestrictedSSH" # deliberate flaw for the scanner.
    priority                   = 1001
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
  security_rule {
    name                       = "AllowUnrestrictedRDP" # deliberate flaw for the scanner.
    priority                   = 1002
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "3389"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
  tags = {
    purpose = "lab"
  }
}

resource "azurerm_network_security_group" "lab_secure" {
  name                = "nsgsecure${random_string.suffix.result}"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  security_rule {
    name                       = "AllowSpecificSSH"
    priority                   = 1001
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = "203.0.113.10/32"
    destination_address_prefix = "*"
  }
  tags = {
    purpose = "lab"
  }
}

resource "azurerm_storage_account" "lab_flawed" {
  name                            = "stflaw${random_string.suffix.result}"
  resource_group_name             = azurerm_resource_group.lab.name
  location                        = azurerm_resource_group.lab.location
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  allow_nested_items_to_be_public = true # deliberate flaw for the scanner.
  https_traffic_only_enabled      = false # deliberate flaw for the scanner.
  tags = {
    purpose = "lab"
  }
}

resource "azurerm_storage_account" "lab_secure" {
  name                            = "stsecure${random_string.suffix.result}"
  resource_group_name             = azurerm_resource_group.lab.name
  location                        = azurerm_resource_group.lab.location
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  allow_nested_items_to_be_public = false
  https_traffic_only_enabled      = true
  tags = {
    purpose = "lab"
  }
}

resource "random_string" "suffix" {
  length  = 6
  special = false
  upper   = false
}