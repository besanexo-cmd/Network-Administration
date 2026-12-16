<#
  Prepare-Domain.ps1 - turns a fresh Windows Server 2025 into the bes.ad domain controller.
  Stage 1 (before reboot):  static IP + AD DS + new forest bes.ad  (the server restarts)
  Stage 2 (after reboot):   DNS forwarder for internet + OU Students + sample users
     .\Prepare-Domain.ps1 -Stage 1 -DsrmPassword 'xxxx'
     .\Prepare-Domain.ps1 -Stage 2
#>
param(
    [Parameter(Mandatory)][ValidateSet(1, 2)][int]$Stage,
    [string]$DsrmPassword
)
$ErrorActionPreference = "Stop"
$cfg = Get-Content "$PSScriptRoot\config.json" -Raw | ConvertFrom-Json

if ($Stage -eq 1) {
    $nic = Get-NetAdapter | Where-Object Status -eq "Up" | Select-Object -First 1
    $cur = Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 | Select-Object -First 1
    $gw  = (Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Select-Object -First 1).NextHop
    Write-Host "Current IP $($cur.IPAddress), gateway $gw" -ForegroundColor DarkGray
    if ($cur.IPAddress -ne $cfg.ServerIP) {
        Set-NetIPInterface -InterfaceIndex $nic.ifIndex -Dhcp Disabled
        Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 | Remove-NetIPAddress -Confirm:$false
        Remove-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix "0.0.0.0/0" -Confirm:$false -ErrorAction SilentlyContinue
        New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $cfg.ServerIP -PrefixLength 24 -DefaultGateway $gw | Out-Null
    }
    Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $gw
    $gw | Set-Content "$PSScriptRoot\gateway.txt"
    Install-WindowsFeature AD-Domain-Services -IncludeManagementTools | Out-Null
    Import-Module ADDSDeployment
    Install-ADDSForest -DomainName $cfg.Domain -DomainNetbiosName $cfg.NetBIOS -InstallDns `
        -SafeModeAdministratorPassword (ConvertTo-SecureString $DsrmPassword -AsPlainText -Force) -Force
}
else {
    $gw = (Get-Content "$PSScriptRoot\gateway.txt" -ErrorAction SilentlyContinue)
    if (-not $gw) { $gw = "192.168.31.2" }
    if (-not ((Get-DnsServerForwarder).IPAddress | Where-Object { $_.IPAddressToString -eq $gw })) { Add-DnsServerForwarder -IPAddress $gw }
    Import-Module ActiveDirectory
    $ou = "OU=Students,$($cfg.DomainDN)"
    if (-not (Get-ADOrganizationalUnit -Filter "Name -eq 'Students'")) { New-ADOrganizationalUnit -Name Students -Path $cfg.DomainDN }
    $users = @(
        @{ f = "Ahmad"; l = "Ali";   u = "aali" },
        @{ f = "Sara";  l = "Omar";  u = "somar" },
        @{ f = "Lina";  l = "Hasan"; u = "lhasan" }
    )
    foreach ($x in $users) {
        if (-not (Get-ADUser -Filter "SamAccountName -eq '$($x.u)'")) {
            New-ADUser -Name "$($x.f) $($x.l)" -GivenName $x.f -Surname $x.l -SamAccountName $x.u `
                -UserPrincipalName "$($x.u)@$($cfg.Domain)" -EmailAddress "$($x.u)@$($cfg.Domain)" -Path $ou `
                -AccountPassword (ConvertTo-SecureString "Student@2026!" -AsPlainText -Force) -Enabled $true
            Write-Host "user $($x.u) created"
        }
    }
    Resolve-DnsName generativelanguage.googleapis.com -Type A | Select-Object -First 1 | Format-Table Name, IPAddress
    Write-Host "Domain ready. Next: .\Setup-BesAI.ps1" -ForegroundColor Green
}
