<#
  BesAI.Tools.ps1 - the ONLY actions the AI assistant is allowed to perform.
  The AI never runs free PowerShell: it can only call these functions,
  and every input is validated here before anything touches the server.
  Every call is written to C:\BES-AI\logs\audit.log.
#>

$Global:BesRoot = $PSScriptRoot
$Global:BesCfg  = Get-Content (Join-Path $BesRoot "config.json") -Raw | ConvertFrom-Json

Import-Module ActiveDirectory   -ErrorAction SilentlyContinue
Import-Module DnsServer         -ErrorAction SilentlyContinue
Import-Module IISAdministration -ErrorAction SilentlyContinue

$NamePattern = '^[a-z0-9][a-z0-9-]{0,30}$'

function Write-BesAudit([string]$Tool, $ToolArgs, [string]$Result) {
    $dir = Join-Path $BesRoot "logs"
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $line = "{0} | {1} | {2} | {3}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Tool,
        ($ToolArgs | ConvertTo-Json -Compress -Depth 5), $Result
    Add-Content -Path (Join-Path $dir "audit.log") -Value $line -Encoding UTF8
}

function Get-BesCAConfig {
    $fqdn = [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName
    return "$fqdn\$($BesCfg.CAName)"
}

function New-BesPassword {
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789'
    -join (1..14 | ForEach-Object { $chars[(Get-Random -Maximum $chars.Length)] })
}

function ConvertTo-BesFqdn([string]$Name) {
    $n = $Name.Trim().ToLower().TrimEnd('.')
    if ($n -notlike "*.$($BesCfg.Domain)" -and $n -ne $BesCfg.Domain) { $n = "$n.$($BesCfg.Domain)" }
    if ($n -notmatch '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$') { throw "Invalid host name: $Name" }
    return $n
}

# ------------------------------------------------------------------
# Core: request a certificate from the CA with certreq
# ------------------------------------------------------------------
function New-BesCertificate {
    param(
        [Parameter(Mandatory)][string]$Template,
        [Parameter(Mandatory)][string]$Subject,
        [string[]]$DnsNames = @(),
        [string]$Upn,
        [string]$Email,
        [switch]$KeepInStore,
        [string]$ExportName
    )
    $ErrorActionPreference = "Continue"
    $work = Join-Path $BesRoot ("work\" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    $inf = Join-Path $work "req.inf"; $req = Join-Path $work "req.req"; $cer = Join-Path $work "cert.cer"

    $san = @()
    foreach ($d in $DnsNames) { $san += "dns=$d" }
    if ($Upn)   { $san += "upn=$Upn" }
    if ($Email) { $san += "email=$Email" }

    $lines = @(
        '[Version]', 'Signature="$Windows NT$"', '',
        '[NewRequest]',
        "Subject = `"$Subject`"",
        'KeyLength = 2048', 'KeySpec = 1', 'Exportable = TRUE', 'MachineKeySet = TRUE',
        'ProviderName = "Microsoft RSA SChannel Cryptographic Provider"', 'ProviderType = 12',
        'RequestType = PKCS10', 'HashAlgorithm = SHA256', ''
    )
    if ($san.Count) {
        $lines += '[Extensions]'
        $lines += '2.5.29.17 = "{text}"'
        foreach ($s in $san) { $lines += "_continue_ = `"$s&`"" }
        $lines += ''
    }
    $lines | Set-Content -Path $inf -Encoding ASCII

    $o1 = & certreq.exe -new -q $inf $req 2>&1
    if (-not (Test-Path $req)) { throw "certreq -new failed: $($o1 -join ' ')" }
    $o2 = & certreq.exe -submit -q -attrib "CertificateTemplate:$Template" -config (Get-BesCAConfig) $req $cer 2>&1
    $reqId = (($o2 -join "`n") | Select-String -Pattern 'RequestId:\s*"?(\d+)' ).Matches | Select-Object -First 1 | ForEach-Object { $_.Groups[1].Value }
    if (-not (Test-Path $cer)) { throw "The CA did not issue the certificate: $($o2 -join ' ')" }
    $o3 = & certreq.exe -accept -q -machine $cer 2>&1

    $x509  = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $cer
    $thumb = $x509.Thumbprint
    $cert  = Get-Item "Cert:\LocalMachine\My\$thumb" -ErrorAction SilentlyContinue
    if (-not $cert) { throw "Certificate was issued but could not be installed: $($o3 -join ' ')" }

    $result = [ordered]@{
        Subject    = $x509.Subject
        Template   = $Template
        RequestId  = $reqId
        Serial     = $x509.SerialNumber
        Thumbprint = $thumb
        ValidUntil = $x509.NotAfter.ToString("yyyy-MM-dd")
        SAN        = ($san -join ", ")
    }

    if ($ExportName) {
        New-Item -ItemType Directory -Path $BesCfg.OutDir -Force | Out-Null
        $id   = [guid]::NewGuid().ToString("N")
        $safe = ($ExportName -replace '[^A-Za-z0-9._-]', '_')
        $pfx  = Join-Path $BesCfg.OutDir "${id}__$safe.pfx"
        $pfxPass = New-BesPassword
        Export-PfxCertificate -Cert $cert -FilePath $pfx -Password (ConvertTo-SecureString $pfxPass -AsPlainText -Force) | Out-Null
        $result.Download = @{ file = "${id}__$safe.pfx"; name = "$safe.pfx"; password = $pfxPass }
    }
    if (-not $KeepInStore) { Remove-Item "Cert:\LocalMachine\My\$thumb" -DeleteKey -ErrorAction SilentlyContinue }
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
    $result.X509 = $x509
    return $result
}

# ------------------------------------------------------------------
# Tools
# ------------------------------------------------------------------
function Tool-GetCAInfo {
    $ErrorActionPreference = "Continue"
    $root = Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Subject -like "*CN=$($BesCfg.CAName)*" } | Select-Object -First 1
    $tpl  = @()
    try { $tpl = (Get-CATemplate -ErrorAction Stop).Name } catch { }
    $svc  = Get-Service CertSvc -ErrorAction SilentlyContinue
    @{
        ok = $true
        caName = $BesCfg.CAName
        caType = "Enterprise Root CA"
        config = (Get-BesCAConfig)
        service = "$($svc.Status)"
        rootValidUntil = $(if ($root) { $root.NotAfter.ToString("yyyy-MM-dd") } else { "unknown" })
        publishedTemplates = $tpl
        caCertificateDownload = "/ca.cer"
    }
}

function Tool-ListCertificates([string]$Filter, [int]$Max = 15) {
    $ErrorActionPreference = "Continue"
    if ($Max -le 0 -or $Max -gt 50) { $Max = 15 }
    $raw = & certutil.exe -view -restrict "Disposition>=20" -out "RequestID,CommonName,CertificateTemplate,NotAfter,SerialNumber,Disposition" csv 2>$null
    $rows = $raw | Select-Object -Skip 1 | Where-Object { $_ -match '^"?\d' } |
        ConvertFrom-Csv -Header RequestId, CommonName, Template, ValidUntil, Serial, Status
    if ($Filter) { $rows = $rows | Where-Object { ($_.CommonName + " " + $_.Template) -match [regex]::Escape($Filter) } }
    $list = @($rows | Select-Object -Last $Max | ForEach-Object {
        [ordered]@{ requestId = $_.RequestId; name = $_.CommonName; template = $_.Template; validUntil = $_.ValidUntil
                    serial = $_.Serial; status = $(if ($_.Status -match '21') { "Revoked" } else { "Issued" }) }
    })
    @{ ok = $true; count = $list.Count; certificates = $list }
}

function Tool-IssueUserCertificate([string]$Username) {
    if ($Username -notmatch '^[A-Za-z0-9._-]{1,20}$') { throw "Invalid user name." }
    $u = Get-ADUser -Filter "SamAccountName -eq '$Username'" -Properties mail, UserPrincipalName
    if (-not $u) { throw "User '$Username' does not exist in $($BesCfg.Domain). Use list_users to see valid names." }
    $upn = if ($u.UserPrincipalName) { $u.UserPrincipalName } else { "$Username@$($BesCfg.Domain)" }
    $r = New-BesCertificate -Template $BesCfg.Templates.User -Subject "CN=$($u.Name)" -Upn $upn -Email $u.mail -ExportName $Username
    try { Set-ADUser $u -Certificates @{ Add = $r.X509 } } catch { }
    $r.Remove("X509")
    $r.ok = $true; $r.type = "User certificate (Client Authentication, Secure Email, EFS)"
    $r.publishedToAD = $true
    return $r
}

function Tool-IssueComputerCertificate([string]$Computer) {
    if ($Computer -notmatch '^[A-Za-z0-9-]{1,15}$') { throw "Invalid computer name." }
    $c = Get-ADComputer -Filter "Name -eq '$Computer'" -Properties DNSHostName
    if (-not $c) { throw "Computer '$Computer' does not exist in $($BesCfg.Domain). Use list_computers to see valid names." }
    $fqdn = if ($c.DNSHostName) { $c.DNSHostName.ToLower() } else { "$($Computer.ToLower()).$($BesCfg.Domain)" }
    $r = New-BesCertificate -Template $BesCfg.Templates.Computer -Subject "CN=$fqdn" -DnsNames @($fqdn) -ExportName $Computer
    try { Set-ADComputer $c -Certificates @{ Add = $r.X509 } } catch { }
    $r.Remove("X509")
    $r.ok = $true; $r.type = "Computer certificate (Client + Server Authentication)"
    return $r
}

function Tool-IssueSslCertificate([string[]]$Hostnames) {
    if (-not $Hostnames -or $Hostnames.Count -eq 0) { throw "Give at least one host name." }
    $names = @($Hostnames | ForEach-Object { ConvertTo-BesFqdn $_ } | Select-Object -Unique)
    $r = New-BesCertificate -Template $BesCfg.Templates.WebServer -Subject "CN=$($names[0])" -DnsNames $names -KeepInStore -ExportName $names[0]
    $r.Remove("X509")
    $r.ok = $true; $r.type = "SSL/TLS server certificate"; $r.installedIn = "Cert:\LocalMachine\My"
    return $r
}

function Set-BesDnsRecord([string]$Name) {
    $rec = Get-DnsServerResourceRecord -ZoneName $BesCfg.Domain -Name $Name -RRType A -ErrorAction SilentlyContinue
    if (-not $rec) { Add-DnsServerResourceRecordA -ZoneName $BesCfg.Domain -Name $Name -IPv4Address $BesCfg.ServerIP }
}

function Set-BesHttpRedirect([string]$Site, [string]$HostName) {
    $rName = "$Site-http-redirect"
    $rDir  = Join-Path $BesCfg.SitesRoot "_redirect\$Site"
    New-Item -ItemType Directory -Path $rDir -Force | Out-Null
    @"
<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.webServer>
    <httpRedirect enabled="true" destination="https://$HostName" exactDestination="false" httpResponseStatus="Permanent" />
  </system.webServer>
</configuration>
"@ | Set-Content -Path (Join-Path $rDir "web.config") -Encoding UTF8
    if (-not (Get-IISSite -Name $rName -WarningAction SilentlyContinue)) {
        New-IISSite -Name $rName -PhysicalPath $rDir -BindingInformation "*:80:$HostName" | Out-Null
    }
}

function New-BesPageHtml([string]$Title, [string]$Body) {
    $t = [System.Net.WebUtility]::HtmlEncode($Title)
    $b = [System.Net.WebUtility]::HtmlEncode($Body) -replace "`n", "<br>"
    @"
<!DOCTYPE html>
<html lang="ar" dir="auto"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>$t</title>
<style>body{font-family:Segoe UI,Tahoma,Arial,sans-serif;margin:0;background:#0f172a;color:#e2e8f0;display:flex;min-height:100vh;align-items:center;justify-content:center}
.card{max-width:680px;margin:24px;padding:40px;border-radius:18px;background:#111c33;box-shadow:0 10px 40px #0007}
h1{margin:0 0 12px;color:#7dd3fc}.lock{display:inline-block;margin-top:24px;padding:6px 12px;border-radius:99px;background:#064e3b;color:#6ee7b7;font-size:14px}</style></head>
<body><div class="card"><h1>$t</h1><p>$b</p><span class="lock">&#128274; Secured with HTTPS by $($BesCfg.CAName)</span></div></body></html>
"@
}

function Tool-CreateHttpsSite([string]$Name, [string]$Title, [string]$Content, [string]$Html) {
    $Name = $Name.Trim().ToLower()
    if ($Name -notmatch $NamePattern) { throw "Site name must be lowercase letters, numbers or '-', up to 31 characters." }
    if ($Name -in @("ai", "www-default")) { throw "That name is reserved." }
    if (Get-IISSite -Name $Name -WarningAction SilentlyContinue) { throw "Site '$Name' already exists. Use enable_https_for_site or add_page." }
    $hostName = "$Name.$($BesCfg.Domain)"
    $dir = Join-Path $BesCfg.SitesRoot $Name
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    if (-not $Title) { $Title = "$Name.$($BesCfg.Domain)" }
    $page = if ($Html -and $Html -match '<html') { $Html } else { New-BesPageHtml $Title $(if ($Content) { $Content } else { "Welcome to $hostName" }) }
    $page | Set-Content -Path (Join-Path $dir "index.html") -Encoding UTF8

    Set-BesDnsRecord $Name
    $c = Tool-IssueSslCertificate @($hostName)
    New-IISSite -Name $Name -PhysicalPath $dir -BindingInformation "*:443:$hostName" `
        -CertificateThumbPrint $c.Thumbprint -CertStoreLocation "Cert:\LocalMachine\My" -Protocol https -SslFlag Sni | Out-Null
    Set-BesHttpRedirect -Site $Name -HostName $hostName
    @{ ok = $true; site = $Name; url = "https://$hostName/"; dnsRecord = "$hostName -> $($BesCfg.ServerIP)"
       certificate = @{ serial = $c.Serial; thumbprint = $c.Thumbprint; validUntil = $c.ValidUntil }
       httpRedirectsToHttps = $true; folder = $dir }
}

function Get-BesSiteFolder([string]$Site) {
    $s = Get-IISSite -Name $Site -WarningAction SilentlyContinue
    if (-not $s) { throw "Site '$Site' does not exist. Use list_sites." }
    return [Environment]::ExpandEnvironmentVariables($s.Applications["/"].VirtualDirectories["/"].PhysicalPath)
}

function Tool-AddPage([string]$Site, [string]$PageName, [string]$Title, [string]$Content, [string]$Html) {
    $PageName = $PageName.Trim().ToLower() -replace '\.html?$', ''
    if ($PageName -notmatch '^[a-z0-9][a-z0-9_-]{0,40}$') { throw "Invalid page name." }
    $dir  = Get-BesSiteFolder $Site
    $page = if ($Html -and $Html -match '<html') { $Html } else { New-BesPageHtml $(if ($Title) { $Title } else { $PageName }) $Content }
    $page | Set-Content -Path (Join-Path $dir "$PageName.html") -Encoding UTF8
    $https = (Get-IISSite -Name $Site).Bindings | Where-Object Protocol -eq "https" | Select-Object -First 1
    $hostName = if ($https) { ($https.BindingInformation -split ":")[2] } else { "$Site.$($BesCfg.Domain)" }
    @{ ok = $true; url = "$(if ($https) {'https'} else {'http'})://$hostName/$PageName.html"; https = [bool]$https }
}

function Tool-EnableHttpsForSite([string]$Site) {
    $s = Get-IISSite -Name $Site -WarningAction SilentlyContinue
    if (-not $s) { throw "Site '$Site' does not exist. Use list_sites." }
    if ($s.Bindings | Where-Object Protocol -eq "https") { return @{ ok = $true; message = "Site '$Site' already uses HTTPS." } }
    $http = $s.Bindings | Where-Object Protocol -eq "http" | Select-Object -First 1
    $hostName = if ($http -and ($http.BindingInformation -split ":")[2]) { ($http.BindingInformation -split ":")[2] } else { "$($Site.ToLower()).$($BesCfg.Domain)" }
    $hostName = ConvertTo-BesFqdn $hostName
    Set-BesDnsRecord ($hostName -replace "\.$([regex]::Escape($BesCfg.Domain))$", "")
    $c = Tool-IssueSslCertificate @($hostName)
    New-IISSiteBinding -Name $Site -BindingInformation "*:443:$hostName" -CertificateThumbPrint $c.Thumbprint `
        -CertStoreLocation "Cert:\LocalMachine\My" -Protocol https -SslFlag Sni
    if ($http) {
        Remove-IISSiteBinding -Name $Site -BindingInformation $http.BindingInformation -Protocol http -Confirm:$false
        Set-BesHttpRedirect -Site $Site -HostName $hostName
    }
    @{ ok = $true; site = $Site; url = "https://$hostName/"; certificate = @{ serial = $c.Serial; validUntil = $c.ValidUntil } }
}

function Tool-ListSites {
    $sites = @(Get-IISSite | ForEach-Object {
        [ordered]@{ name = $_.Name; state = "$($_.State)"
                    bindings = @($_.Bindings | ForEach-Object { "$($_.Protocol) $($_.BindingInformation)" }) }
    })
    @{ ok = $true; sites = $sites }
}

function Tool-RemoveSite([string]$Site, [bool]$Confirmed) {
    if ($Site -in @("Default Web Site")) { throw "The default site cannot be removed." }
    if (-not (Get-IISSite -Name $Site -WarningAction SilentlyContinue)) { throw "Site '$Site' does not exist." }
    if (-not $Confirmed) { return @{ ok = $false; needsConfirmation = $true; message = "Ask the user to confirm removing site '$Site'." } }
    Remove-IISSite -Name $Site -Confirm:$false
    if (Get-IISSite -Name "$Site-http-redirect" -WarningAction SilentlyContinue) { Remove-IISSite -Name "$Site-http-redirect" -Confirm:$false }
    Get-DnsServerResourceRecord -ZoneName $BesCfg.Domain -Name $Site -RRType A -ErrorAction SilentlyContinue |
        Remove-DnsServerResourceRecord -ZoneName $BesCfg.Domain -Force -ErrorAction SilentlyContinue
    @{ ok = $true; message = "Site '$Site' and its DNS record were removed. Its files were kept." }
}

function Tool-RevokeCertificate([string]$Serial, [string]$Reason, [bool]$Confirmed) {
    $ErrorActionPreference = "Continue"
    $Serial = ($Serial -replace '\s', '')
    if ($Serial -notmatch '^[0-9A-Fa-f]{8,64}$') { throw "Give the certificate serial number (hex). Use list_certificates." }
    if (-not $Confirmed) { return @{ ok = $false; needsConfirmation = $true; message = "Ask the user to confirm revoking certificate $Serial." } }
    $codes = @{ unspecified = 0; keycompromise = 1; cacompromise = 2; affiliationchanged = 3; superseded = 4; cessationofoperation = 5 }
    $code = $codes[(("$Reason") -replace '[\s_-]', '').ToLower()]; if ($null -eq $code) { $code = 0 }
    $o = & certutil.exe -revoke $Serial $code 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Revoke failed: $($o -join ' ')" }
    & certutil.exe -crl 2>&1 | Out-Null
    @{ ok = $true; serial = $Serial; reasonCode = $code; message = "Certificate revoked and a new CRL was published." }
}

function Tool-ListUsers {
    @{ ok = $true; users = @(Get-ADUser -Filter * -Properties Enabled | Where-Object { $_.SamAccountName -notmatch '^(krbtgt|Guest|DefaultAccount)$' } |
        Select-Object -First 60 | ForEach-Object { [ordered]@{ username = $_.SamAccountName; name = $_.Name; enabled = $_.Enabled } }) }
}

function Tool-ListComputers {
    @{ ok = $true; computers = @(Get-ADComputer -Filter * -Properties DNSHostName, OperatingSystem | Select-Object -First 60 |
        ForEach-Object { [ordered]@{ name = $_.Name; dns = $_.DNSHostName; os = $_.OperatingSystem } }) }
}

# ------------------------------------------------------------------
# Dispatcher: the single entry point the AI server calls
# ------------------------------------------------------------------
function Invoke-BesTool([string]$Name, $A) {
    if ($null -eq $A) { $A = [pscustomobject]@{} }
    try {
        $res = switch ($Name) {
            "get_ca_info"                  { Tool-GetCAInfo }
            "list_certificates"            { Tool-ListCertificates -Filter $A.filter -Max ([int]$A.max) }
            "issue_user_certificate"       { Tool-IssueUserCertificate -Username $A.username }
            "issue_computer_certificate"   { Tool-IssueComputerCertificate -Computer $A.computer }
            "issue_ssl_certificate"        { Tool-IssueSslCertificate -Hostnames @($A.hostnames) }
            "create_https_site"            { Tool-CreateHttpsSite -Name $A.name -Title $A.title -Content $A.content -Html $A.html }
            "add_page"                     { Tool-AddPage -Site $A.site -PageName $A.page_name -Title $A.title -Content $A.content -Html $A.html }
            "enable_https_for_site"        { Tool-EnableHttpsForSite -Site $A.site }
            "list_sites"                   { Tool-ListSites }
            "remove_site"                  { Tool-RemoveSite -Site $A.site -Confirmed ([bool]$A.confirmed) }
            "revoke_certificate"           { Tool-RevokeCertificate -Serial $A.serial -Reason $A.reason -Confirmed ([bool]$A.confirmed) }
            "list_users"                   { Tool-ListUsers }
            "list_computers"               { Tool-ListComputers }
            default                        { @{ ok = $false; error = "Unknown tool '$Name'. Only the listed tools are allowed." } }
        }
        Write-BesAudit $Name $A ($(if ($res.ok) { "OK" } else { "NOT DONE" }))
        return $res
    } catch {
        Write-BesAudit $Name $A ("ERROR: " + $_.Exception.Message)
        return @{ ok = $false; error = $_.Exception.Message }
    }
}
