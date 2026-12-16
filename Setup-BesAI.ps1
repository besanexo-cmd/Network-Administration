<#
  Setup-BesAI.ps1 - one-time setup of the BES AI Certificate Assistant
  Run on the domain controller (domain from config.json) in PowerShell as BES\Administrator:
      Set-ExecutionPolicy RemoteSigned -Scope Process -Force
      C:\BES-AI\Setup-BesAI.ps1

  What it does:
   1. Installs AD CS (Enterprise Root CA "BES-Root-CA") and IIS
   2. Creates 3 certificate templates: BESWebServer, BESUser, BESComputer
   3. Creates DNS ai.<Domain> and an SSL certificate for it from the CA
   4. Registers the AI server as a startup task (runs as BES\Administrator)
   Safe to run again: every step checks what already exists.
#>
$ErrorActionPreference = "Stop"
$Root = "C:\BES-AI"
$Here = $PSScriptRoot
if ($Here -ne $Root) {
    New-Item -ItemType Directory -Path $Root -Force | Out-Null
    Copy-Item "$Here\*" $Root -Recurse -Force
    Write-Host "Copied files to $Root" -ForegroundColor DarkGray
}
New-Item -ItemType Directory -Path "$Root\logs", "$Root\out" -Force | Out-Null
Start-Transcript -Path "$Root\logs\setup.log" -Append | Out-Null
function Step($n, $t) { Write-Host "`n[$n] $t" -ForegroundColor Cyan }

$cfgPath = "$Root\config.json"
$cfg = Get-Content $cfgPath -Raw | ConvertFrom-Json

# ---------------------------------------------------------------- 1
Step 1 "Installing roles: AD CS, IIS"
Install-WindowsFeature ADCS-Cert-Authority, Web-Server, Web-Http-Redirect, Web-Mgmt-Console, Web-Scripting-Tools -IncludeManagementTools | Out-Null
Import-Module ADCSDeployment, ActiveDirectory, DnsServer

$caName = $null
try { $caName = ((& certutil.exe -cainfo name 2>$null) | Select-String "CA name:").ToString().Split(":", 2)[1].Trim() } catch { }
if (-not $caName) {
    Step 2 "Creating Enterprise Root CA '$($cfg.CAName)'"
    Install-AdcsCertificationAuthority -CAType EnterpriseRootCA -CACommonName $cfg.CAName `
        -KeyLength 2048 -HashAlgorithmName SHA256 -ValidityPeriod Years -ValidityPeriodUnits 10 -Force | Out-Null
} else {
    Step 2 "A CA already exists: '$caName' (using it)"
    if ($caName -ne $cfg.CAName) { $cfg.CAName = $caName; $cfg | ConvertTo-Json -Depth 5 | Set-Content $cfgPath -Encoding UTF8 }
}
Start-Service CertSvc
gpupdate /target:computer /force | Out-Null

# ---------------------------------------------------------------- 3
Step 3 "Creating certificate templates"
if (Test-Path "$Root\modules\ADCSTemplate\ADCSTemplate.psd1") {
    Import-Module "$Root\modules\ADCSTemplate\ADCSTemplate.psd1" -Force
} else {
    # Template helper module from the PowerShell Gallery (MIT licence, Ashley McGlone)
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    if (-not (Get-Module -ListAvailable ADCSTemplate)) {
        Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force | Out-Null
        Install-Module ADCSTemplate -Force -Scope AllUsers
    }
    Import-Module ADCSTemplate -Force
}
$base = Export-ADCSTemplate -DisplayName "Web Server" | ConvertFrom-Json
$admins = "$($cfg.NetBIOS)\Domain Admins"
$defs = @(
    @{ Name = $cfg.Templates.WebServer; EKU = @("1.3.6.1.5.5.7.3.1") },
    @{ Name = $cfg.Templates.User;      EKU = @("1.3.6.1.5.5.7.3.2", "1.3.6.1.5.5.7.3.4", "1.3.6.1.4.1.311.10.3.4") },
    @{ Name = $cfg.Templates.Computer;  EKU = @("1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2") }
)
$changed = $false
foreach ($d in $defs) {
    if (Get-ADCSTemplate -DisplayName $d.Name -ErrorAction SilentlyContinue) { Write-Host "   $($d.Name) exists"; continue }
    $t = $base | ConvertTo-Json -Depth 5 | ConvertFrom-Json
    $set = @{
        'flags'                                = ([int]$base.flags -band (-bnot 0x10000)) -bor 0x20000
        'revision'                             = 100
        'msPKI-Template-Schema-Version'        = 2
        'msPKI-Template-Minor-Revision'        = 1
        'msPKI-RA-Signature'                   = 0
        'msPKI-Enrollment-Flag'                = 0
        'msPKI-Private-Key-Flag'               = 16
        'msPKI-Certificate-Name-Flag'          = 1
        'msPKI-Minimal-Key-Size'               = 2048
        'pKIExtendedKeyUsage'                  = $d.EKU
        'msPKI-Certificate-Application-Policy' = $d.EKU
    }
    foreach ($k in $set.Keys) { $t | Add-Member -NotePropertyName $k -NotePropertyValue $set[$k] -Force }
    $t.PSObject.Properties.Remove('pKIDefaultCSPs')
    New-ADCSTemplate -DisplayName $d.Name -JSON ($t | ConvertTo-Json -Depth 5) -Identity $admins -Publish
    Write-Host "   $($d.Name) created and published" -ForegroundColor Green
    $changed = $true
}
if ($changed) { Restart-Service CertSvc; Start-Sleep -Seconds 5 }

# ---------------------------------------------------------------- 4
Step 4 "DNS record and SSL certificate for $($cfg.AIHost)"
. "$Root\BesAI.Tools.ps1"
$aiName = $cfg.AIHost -replace "\.$([regex]::Escape($cfg.Domain))$", ""
Set-BesDnsRecord $aiName
$existing = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq "CN=$($cfg.AIHost)" -and $_.NotAfter -gt (Get-Date).AddDays(30) } | Select-Object -First 1
$thumb = if ($existing) { $existing.Thumbprint } else { (Tool-IssueSslCertificate @($cfg.AIHost)).Thumbprint }
Write-Host "   certificate $thumb"
$ErrorActionPreference = "Continue"
& netsh.exe http delete sslcert hostnameport="$($cfg.AIHost):443" 2>&1 | Out-Null
& netsh.exe http add sslcert hostnameport="$($cfg.AIHost):443" certhash=$thumb appid="{4dc3e181-e14b-4a21-b022-59fc669b0914}" certstorename=MY | Out-Null
New-NetFirewallRule -DisplayName "BES AI HTTPS" -Direction Inbound -Protocol TCP -LocalPort 443, 80 -Action Allow -ErrorAction SilentlyContinue | Out-Null

# Let the local browser sign in automatically (Local intranet zone)
$zone = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Domains\$($cfg.Domain)\$aiName"
New-Item -Path $zone -Force | Out-Null
Set-ItemProperty -Path $zone -Name https -Value 1 -Type DWord

# Windows sign-in to ai.<domain> from this server: HTTP SPN + loopback name, and let Edge sign in automatically
& setspn.exe -S "HTTP/$($cfg.AIHost)" $env:COMPUTERNAME 2>&1 | Out-Null
New-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0" -Name BackConnectionHostNames -PropertyType MultiString -Value $cfg.AIHost -Force | Out-Null
New-Item "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Force | Out-Null
Set-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name AuthServerAllowlist -Value "*.$($cfg.Domain)"
& klist.exe purge 2>&1 | Out-Null

$ErrorActionPreference = "Stop"
# ---------------------------------------------------------------- 5
Step 5 "Registering the AI server as a startup task"
$taskUser = "$($cfg.NetBIOS)\Administrator"
$secure = Read-Host "Type the password of $taskUser (the AI server runs as this account), then press Enter" -AsSecureString
$cred = New-Object System.Management.Automation.PSCredential($taskUser, $secure)
$action   = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$Root\Start-BesAI.ps1`"" -WorkingDirectory $Root
$trigger  = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable
Unregister-ScheduledTask -TaskName "BES-AI-Assistant" -Confirm:$false -ErrorAction SilentlyContinue
Register-ScheduledTask -TaskName "BES-AI-Assistant" -Action $action -Trigger $trigger -Settings $settings `
    -User $cred.UserName -Password $cred.GetNetworkCredential().Password -RunLevel Highest | Out-Null
Start-ScheduledTask -TaskName "BES-AI-Assistant"
Start-Sleep -Seconds 8

try {
    $s = Invoke-RestMethod "https://$($cfg.AIHost)/api/status" -UseDefaultCredentials -UseBasicParsing
    Write-Host "`nBES AI is running: https://$($cfg.AIHost)/  (signed in as $($s.user))" -ForegroundColor Green
} catch {
    Write-Host "`nThe task started but the page did not answer yet. Check $Root\logs\server.log" -ForegroundColor Yellow
}
Write-Host "Next: open https://$($cfg.AIHost)/ in Edge and paste your Gemini API key in the setup box." -ForegroundColor Green
Stop-Transcript | Out-Null
