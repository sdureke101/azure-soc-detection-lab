locals {
  wazuh_ip = "10.10.1.10"
  linux_ip = "10.10.1.20"
  win_ip   = "10.10.1.30"
  tags     = { project = "soc-detection-lab" }
}

resource "azurerm_resource_group" "lab" {
  name     = "${var.prefix}-rg"
  location = var.location
  tags     = local.tags
}

# ---------------------------------------------------------------- network

resource "azurerm_virtual_network" "lab" {
  name                = "${var.prefix}-vnet"
  address_space       = ["10.10.0.0/16"]
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = local.tags
}

resource "azurerm_subnet" "lab" {
  name                 = "lab"
  resource_group_name  = azurerm_resource_group.lab.name
  virtual_network_name = azurerm_virtual_network.lab.name
  address_prefixes     = ["10.10.1.0/24"]
}

# Inbound from the internet is allowed ONLY from your IP. Traffic inside the VNet is allowed by
# Azure's default rules, which is how agents reach the manager on 1514/1515.
resource "azurerm_network_security_group" "lab" {
  name                = "${var.prefix}-nsg"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = local.tags

  security_rule {
    name                       = "allow-admin-from-my-ip"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_ranges    = ["22", "443", "3389"]
    source_address_prefix      = var.my_ip_cidr
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "deny-other-internet"
    priority                   = 4000
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "Internet"
    destination_address_prefix = "*"
  }
}

resource "azurerm_subnet_network_security_group_association" "lab" {
  subnet_id                 = azurerm_subnet.lab.id
  network_security_group_id = azurerm_network_security_group.lab.id
}

# Each VM gets a public IP for admin access and outbound internet (package installs).
resource "azurerm_public_ip" "vm" {
  for_each            = toset(concat(["wazuh", "win"], var.deploy_linux_endpoint ? ["linux"] : []))
  name                = "${var.prefix}-${each.key}-pip"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  allocation_method   = "Static"
  sku                 = "Standard"
  tags                = local.tags
}

resource "azurerm_network_interface" "wazuh" {
  name                = "${var.prefix}-wazuh-nic"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = local.tags

  ip_configuration {
    name                          = "primary"
    subnet_id                     = azurerm_subnet.lab.id
    private_ip_address_allocation = "Static"
    private_ip_address            = local.wazuh_ip
    public_ip_address_id          = azurerm_public_ip.vm["wazuh"].id
  }
}

resource "azurerm_network_interface" "linux" {
  count               = var.deploy_linux_endpoint ? 1 : 0
  name                = "${var.prefix}-linux-nic"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = local.tags

  ip_configuration {
    name                          = "primary"
    subnet_id                     = azurerm_subnet.lab.id
    private_ip_address_allocation = "Static"
    private_ip_address            = local.linux_ip
    public_ip_address_id          = azurerm_public_ip.vm["linux"].id
  }
}

resource "azurerm_network_interface" "win" {
  name                = "${var.prefix}-win-nic"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = local.tags

  ip_configuration {
    name                          = "primary"
    subnet_id                     = azurerm_subnet.lab.id
    private_ip_address_allocation = "Static"
    private_ip_address            = local.win_ip
    public_ip_address_id          = azurerm_public_ip.vm["win"].id
  }
}

# ---------------------------------------------------------------- Wazuh server

resource "azurerm_linux_virtual_machine" "wazuh" {
  name                  = "${var.prefix}-wazuh"
  computer_name         = "wazuh"
  location              = azurerm_resource_group.lab.location
  resource_group_name   = azurerm_resource_group.lab.name
  size                  = var.wazuh_vm_size
  admin_username        = var.admin_username
  network_interface_ids = [azurerm_network_interface.wazuh.id]
  tags                  = local.tags

  admin_ssh_key {
    username   = var.admin_username
    public_key = file(pathexpand(var.ssh_public_key_path))
  }

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "StandardSSD_LRS"
    disk_size_gb         = 64
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "0001-com-ubuntu-server-jammy"
    sku       = "22_04-lts-gen2"
    version   = "latest"
  }

  custom_data = base64encode(templatefile("${path.module}/../scripts/wazuh-server.sh", {
    wazuh_version = var.wazuh_version
  }))
}

# ---------------------------------------------------------------- Ubuntu endpoint

resource "azurerm_linux_virtual_machine" "linux" {
  count                 = var.deploy_linux_endpoint ? 1 : 0
  name                  = "${var.prefix}-linux"
  computer_name         = "linux-endpoint"
  location              = azurerm_resource_group.lab.location
  resource_group_name   = azurerm_resource_group.lab.name
  size                  = var.linux_vm_size
  admin_username        = var.admin_username
  network_interface_ids = [azurerm_network_interface.linux[0].id]
  tags                  = local.tags

  admin_ssh_key {
    username   = var.admin_username
    public_key = file(pathexpand(var.ssh_public_key_path))
  }

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "StandardSSD_LRS"
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "0001-com-ubuntu-server-jammy"
    sku       = "22_04-lts-gen2"
    version   = "latest"
  }

  custom_data = base64encode(templatefile("${path.module}/../scripts/linux-endpoint.sh", {
    manager_ip    = local.wazuh_ip
    agent_version = var.wazuh_agent_version
  }))
}

# ---------------------------------------------------------------- Windows endpoint

resource "azurerm_windows_virtual_machine" "win" {
  name                  = "${var.prefix}-win"
  computer_name         = "win-endpoint"
  location              = azurerm_resource_group.lab.location
  resource_group_name   = azurerm_resource_group.lab.name
  size                  = var.windows_vm_size
  admin_username        = var.admin_username
  admin_password        = var.windows_admin_password
  network_interface_ids = [azurerm_network_interface.win.id]
  tags                  = local.tags

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "StandardSSD_LRS"
  }

  source_image_reference {
    publisher = "MicrosoftWindowsServer"
    offer     = "WindowsServer"
    sku       = "2022-datacenter-g2"
    version   = "latest"
  }

  # Azure drops this file at C:\AzureData\CustomData.bin; the extension below runs it.
  custom_data = base64encode(templatefile("${path.module}/../scripts/windows-endpoint.ps1", {
    manager_ip    = local.wazuh_ip
    agent_version = var.wazuh_agent_version
  }))
}

resource "azurerm_virtual_machine_extension" "win_bootstrap" {
  name                 = "bootstrap"
  virtual_machine_id   = azurerm_windows_virtual_machine.win.id
  publisher            = "Microsoft.Compute"
  type                 = "CustomScriptExtension"
  type_handler_version = "1.10"

  settings = jsonencode({
    commandToExecute = "powershell -NoProfile -ExecutionPolicy Bypass -Command \"Copy-Item C:\\AzureData\\CustomData.bin C:\\AzureData\\bootstrap.ps1 -Force; & C:\\AzureData\\bootstrap.ps1\""
  })

  # The Windows agent needs the manager up before it can enroll.
  depends_on = [azurerm_linux_virtual_machine.wazuh]
}

# ---------------------------------------------------------------- auto-shutdown (saves credit)

locals {
  vm_ids = merge(
    { wazuh = azurerm_linux_virtual_machine.wazuh.id, win = azurerm_windows_virtual_machine.win.id },
    var.deploy_linux_endpoint ? { linux = azurerm_linux_virtual_machine.linux[0].id } : {}
  )
}

resource "azurerm_dev_test_global_vm_shutdown_schedule" "vm" {
  for_each              = local.vm_ids
  virtual_machine_id    = each.value
  location              = azurerm_resource_group.lab.location
  enabled               = true
  daily_recurrence_time = var.auto_shutdown_time
  timezone              = var.auto_shutdown_timezone

  notification_settings {
    enabled = false
  }
}
