variable "subscription_id" {
  description = "Azure subscription ID (az account show --query id -o tsv)."
  type        = string
}

variable "location" {
  description = "Azure region. Azure for Students only allows some regions; pick one your subscription accepts."
  type        = string
  default     = "uksouth"
}

variable "prefix" {
  description = "Name prefix for every resource."
  type        = string
  default     = "soclab"
}

variable "my_ip_cidr" {
  description = "Your public IP as a /32 (e.g. 203.0.113.7/32). The only address allowed to reach SSH, RDP and the dashboard."
  type        = string
}

variable "admin_username" {
  description = "Admin user on all three VMs."
  type        = string
  default     = "labadmin"
}

variable "ssh_public_key_path" {
  description = "Path to the SSH public key used for the Linux VMs."
  type        = string
  default     = "~/.ssh/soclab.pub"
}

variable "windows_admin_password" {
  description = "Password for the Windows VM admin. Set it in terraform.tfvars (never commit that file)."
  type        = string
  sensitive   = true
}

variable "wazuh_vm_size" {
  description = "Wazuh all-in-one server. Needs 8 GB RAM."
  type        = string
  default     = "Standard_B2ms" # 2 vCPU / 8 GB
}

variable "windows_vm_size" {
  type    = string
  default = "Standard_B2s" # 2 vCPU / 4 GB
}

variable "linux_vm_size" {
  type    = string
  default = "Standard_B1ms" # 1 vCPU / 2 GB
}

variable "deploy_linux_endpoint" {
  description = "Set false if your subscription's vCPU quota is too small for all three VMs."
  type        = bool
  default     = true
}

variable "wazuh_version" {
  description = "Wazuh minor version used by the installer (packages.wazuh.com/<version>/wazuh-install.sh)."
  type        = string
  default     = "4.12"
}

variable "wazuh_agent_version" {
  description = "Exact agent package version. Must not be newer than the manager."
  type        = string
  default     = "4.12.0-1"
}

variable "auto_shutdown_time" {
  description = "Daily auto-shutdown time (HHMM) to protect your credit."
  type        = string
  default     = "2300"
}

variable "auto_shutdown_timezone" {
  description = "Windows time zone name for auto-shutdown, e.g. \"GMT Standard Time\" or \"UTC\"."
  type        = string
  default     = "UTC"
}
