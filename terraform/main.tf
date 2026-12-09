resource "azurerm_resource_group" "lab" {
  name     = "myresources"
  location = var.location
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
  tags = {
    purpose = "lab"
  }
}

resource "azurerm_storage_account" "lab_secure" {
  name                            = "stfsecure${random_string.suffix.result}"
  resource_group_name             = azurerm_resource_group.lab.name
  location                        = azurerm_resource_group.lab.location
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  allow_nested_items_to_be_public = false
  tags = {
    purpose = "lab"
  }
}

resource "random_string" "suffix" {
  length  = 6
  special = false
  upper   = false
}