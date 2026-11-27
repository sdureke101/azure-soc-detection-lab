# Windows endpoint bootstrap: Sysmon + PowerShell logging + Wazuh agent + Atomic Red Team.
# Rendered by Terraform templatefile(): manager_ip and agent_version are substituted.
# Log: C:\soc-lab-bootstrap.log
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Start-Transcript -Path C:\soc-lab-bootstrap.log -Append

$ManagerIp    = "${manager_ip}"
$AgentVersion = "${agent_version}"
$Work         = "C:\soc-lab"
New-Item -ItemType Directory -Force -Path $Work | Out-Null

# ------------------------------------------------------------ PowerShell logging
$psLog = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item -Path $psLog -Force | Out-Null
Set-ItemProperty -Path $psLog -Name EnableScriptBlockLogging -Value 1 -Type DWord

# Process creation auditing with command lines (Security 4688) as a second source next to Sysmon
auditpol /set /subcategory:"Process Creation" /success:enable | Out-Null
$audit = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item -Path $audit -Force | Out-Null
Set-ItemProperty -Path $audit -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord

# ------------------------------------------------------------ Sysmon
Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile "$Work\Sysmon.zip"
Expand-Archive -Path "$Work\Sysmon.zip" -DestinationPath "$Work\Sysmon" -Force
Invoke-WebRequest -Uri 'https://raw.githubusercontent.com/olafhartong/sysmon-modular/master/sysmonconfig.xml' -OutFile "$Work\sysmonconfig.xml"
& "$Work\Sysmon\Sysmon64.exe" -accepteula -i "$Work\sysmonconfig.xml"

# ------------------------------------------------------------ Wazuh agent
$msi = "$Work\wazuh-agent.msi"
Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-$AgentVersion.msi" -OutFile $msi
Start-Process msiexec.exe -Wait -ArgumentList "/i `"$msi`" /q WAZUH_MANAGER=`"$ManagerIp`" WAZUH_AGENT_NAME=`"win-endpoint`""

$ossecConf = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
$extra = @'

<!-- soc-lab: extra log sources -->
<ossec_config>
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Microsoft-Windows-PowerShell/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
</ossec_config>
'@
Add-Content -Path $ossecConf -Value $extra

# The manager can take a few minutes to finish installing; retry the service start.
for ($i = 0; $i -lt 20; $i++) {
    try { Restart-Service -Name WazuhSvc -ErrorAction Stop; break } catch { Start-Sleep -Seconds 30 }
}

# ------------------------------------------------------------ Atomic Red Team
# Defender exclusion for the test folder only, so the test files are not quarantined on download.
# Defender stays on; some tests (e.g. LSASS dump) may still be blocked, which is itself worth noting in the report.
New-Item -ItemType Directory -Force -Path C:\AtomicRedTeam | Out-Null
Add-MpPreference -ExclusionPath 'C:\AtomicRedTeam'

Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force | Out-Null
Set-PSRepository -Name PSGallery -InstallationPolicy Trusted
Install-Module -Name powershell-yaml -Force
Invoke-Expression (Invoke-WebRequest 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing).Content
Install-AtomicRedTeam -getAtomics -Force

Write-Output "[+] $(Get-Date -Format o) Windows endpoint bootstrap complete"
Stop-Transcript
