#!/bin/bash
# Wazuh all-in-one (manager + indexer + dashboard) bootstrap. Runs once via cloud-init.
# Rendered by Terraform templatefile(): only the wazuh_version placeholder is substituted.
# Log: /var/log/soc-lab-bootstrap.log
set -euo pipefail
exec > /var/log/soc-lab-bootstrap.log 2>&1

WAZUH_VERSION="${wazuh_version}"

echo "[*] $(date -Is) starting Wazuh $WAZUH_VERSION install"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y curl tar jq

cd /root
if ! curl -fsSLO "https://packages.wazuh.com/$WAZUH_VERSION/wazuh-install.sh"; then
  echo "[!] Could not download the Wazuh $WAZUH_VERSION installer. Set wazuh_version to a current release."
  exit 1
fi

# -a = all-in-one, -i = skip the hardware check (B2ms is at the minimum)
bash wazuh-install.sh -a -i

# Keep the indexer heap small so manager + dashboard fit in 8 GB.
sed -i 's/^-Xms.*/-Xms2g/; s/^-Xmx.*/-Xmx2g/' /etc/wazuh-indexer/jvm.options
systemctl restart wazuh-indexer

# Save the generated admin passwords where only root can read them.
tar -O -xf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt > /root/wazuh-passwords.txt
chmod 600 /root/wazuh-passwords.txt

echo "[+] $(date -Is) Wazuh install complete. Passwords: sudo cat /root/wazuh-passwords.txt"
