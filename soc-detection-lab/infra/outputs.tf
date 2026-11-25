output "wazuh_public_ip" {
  value = azurerm_public_ip.vm["wazuh"].ip_address
}

output "windows_public_ip" {
  value = azurerm_public_ip.vm["win"].ip_address
}

output "linux_public_ip" {
  value = var.deploy_linux_endpoint ? azurerm_public_ip.vm["linux"].ip_address : ""
}

output "dashboard_url" {
  value = "https://${azurerm_public_ip.vm["wazuh"].ip_address}"
}

output "ssh_wazuh" {
  value = "ssh -i ~/.ssh/soclab ${var.admin_username}@${azurerm_public_ip.vm["wazuh"].ip_address}"
}

output "admin_username" {
  value = var.admin_username
}
