<#
  Start-BesAI.ps1 - the BES AI Certificate Assistant server.
  Serves the chat page on https://<AIHost from config.json> (certificate from the CA)
  and talks to Google Gemini with function calling. Gemini can only call
  the tools defined in BesAI.Tools.ps1.
  Runs as a scheduled task at startup (created by Setup-BesAI.ps1).
#>
$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
. (Join-Path $PSScriptRoot "BesAI.Tools.ps1")
Add-Type -AssemblyName System.Security

$SecretFile = Join-Path $BesRoot "gemini.key"
$WwwDir     = Join-Path $BesRoot "www"
$Global:Sessions  = @{}
$Global:ModelList = @()

function Write-Log([string]$m) {
    $line = "{0} {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $m
    Add-Content -Path (Join-Path $BesRoot "logs\server.log") -Value $line -Encoding UTF8
}

# ---------------- API key (encrypted for this machine) ----------------
function Get-ApiKey {
    if (-not (Test-Path $SecretFile)) { return $null }
    $enc = [IO.File]::ReadAllBytes($SecretFile)
    $raw = [Security.Cryptography.ProtectedData]::Unprotect($enc, $null, "LocalMachine")
    return [Text.Encoding]::UTF8.GetString($raw)
}
function Set-ApiKey([string]$Key) {
    $enc = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($Key.Trim()), $null, "LocalMachine")
    [IO.File]::WriteAllBytes($SecretFile, $enc)
}

# ---------------- Gemini ----------------
function Invoke-Gemini([string]$Method, [string]$Path, $Body) {
    $key = Get-ApiKey
    $uri = "https://generativelanguage.googleapis.com/v1beta/$Path"
    $p = @{ Uri = $uri; Method = $Method; Headers = @{ "x-goog-api-key" = $key }; UseBasicParsing = $true; TimeoutSec = 60 }
    if ($Body) {
        $p.ContentType = "application/json; charset=utf-8"
        $p.Body = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 40 -Compress))
    }
    try {
        $r = Invoke-WebRequest @p
        return ([Text.Encoding]::UTF8.GetString($r.RawContentStream.ToArray()) | ConvertFrom-Json)
    } catch {
        $msg = $_.Exception.Message; $code = 0
        if ($_.Exception.Response) {
            $code = [int]$_.Exception.Response.StatusCode
            try { $sr = New-Object IO.StreamReader($_.Exception.Response.GetResponseStream()); $msg = $sr.ReadToEnd() } catch { }
        }
        throw (New-Object Exception("GEMINI $code $msg"))
    }
}

function Get-ModelCandidates {
    if ($BesCfg.Model) { $Global:ModelList = @("$($BesCfg.Model)"); return $Global:ModelList }
    if ($Global:ModelList.Count) { return $Global:ModelList }
    $all = @()
    try {
        $r = Invoke-Gemini GET "models?pageSize=200" $null
        $all = @($r.models | Where-Object {
            $_.supportedGenerationMethods -contains "generateContent" -and $_.name -match '^models/gemini-(\d+(\.\d+)?)-flash(-lite)?$'
        } | ForEach-Object {
            $v = [double]([regex]::Match($_.name, '\d+(\.\d+)?').Value)
            [pscustomobject]@{ id = $_.name -replace '^models/', ''; v = $v; lite = ($_.name -like '*-lite') }
        } | Sort-Object @{ e = { $_.lite } }, @{ e = { $_.v }; Descending = $true } | ForEach-Object { $_.id })
    } catch { Write-Log "model list failed: $($_.Exception.Message)" }
    if (-not $all.Count) { $all = @("gemini-flash-latest", "gemini-flash-lite-latest") }
    $Global:ModelList = $all
    return $all
}

$SystemPrompt = @"
You are the BES AI Certificate Assistant for the Active Directory domain $($BesCfg.Domain).
The domain has an Enterprise Root Certification Authority called $($BesCfg.CAName) on this server ($($BesCfg.ServerIP)).
You help the administrator with certificates and HTTPS websites by calling the tools you are given.

Rules:
- Act only through the tools. Never claim something was done unless a tool returned ok=true. If a tool returns an error, explain it simply and suggest a fix.
- Each user message starts with the interface language in brackets: reply in that language (Arabic or English), even if the user mixes languages. Keep replies short and clear, and show key facts (URL, serial, validity date) after an action.
- "User certificate" -> issue_user_certificate. "Computer certificate" -> issue_computer_certificate. "SSL/TLS/HTTPS certificate for a name" -> issue_ssl_certificate.
- "Add/create a site or page that is HTTPS" -> create_https_site (new site) or add_page (new page on an existing site). A new site name becomes <name>.$($BesCfg.Domain) with DNS, an SSL certificate from the CA, HTTPS binding and an HTTP->HTTPS redirect.
- When the user asks for page content, write it yourself in the content field (or a complete HTML page in html, in the user's language, under 40 KB).
- "Make site X https" -> enable_https_for_site.
- If a user or computer name is unclear or not found, call list_users or list_computers and ask which one.
- remove_site and revoke_certificate are destructive: first describe exactly what will happen and ask the user to confirm. Call them with confirmed=true only after the user clearly says yes in their latest message.
- PFX files and their passwords are shown to the user directly by the app as a download card. You never see the password; tell the user to use the download card.
- Refuse requests outside certificates, the CA, DNS records for sites and IIS sites on this server.
"@

$ToolDecls = @(
    @{ name = "get_ca_info"; description = "Show the Certification Authority status, name, validity and published templates." },
    @{ name = "list_certificates"; description = "List certificates issued or revoked by the CA, newest last."
       parameters = @{ type = "OBJECT"; properties = @{ filter = @{ type = "STRING"; description = "Optional text to match in the name or template" }; max = @{ type = "INTEGER"; description = "How many (default 15, max 50)" } } } },
    @{ name = "issue_user_certificate"; description = "Issue a user certificate (client authentication, secure email, EFS) for an Active Directory user. Returns a PFX download for the user."
       parameters = @{ type = "OBJECT"; properties = @{ username = @{ type = "STRING"; description = "sAMAccountName, e.g. aali" } }; required = @("username") } },
    @{ name = "issue_computer_certificate"; description = "Issue a computer certificate (client + server authentication) for a domain computer. Returns a PFX download."
       parameters = @{ type = "OBJECT"; properties = @{ computer = @{ type = "STRING"; description = "Computer name, e.g. WIN10" } }; required = @("computer") } },
    @{ name = "issue_ssl_certificate"; description = "Issue an SSL/TLS server certificate for one or more host names in the domain and install it on this server."
       parameters = @{ type = "OBJECT"; properties = @{ hostnames = @{ type = "ARRAY"; items = @{ type = "STRING" }; description = "Host names, e.g. shop or shop.$($BesCfg.Domain)" } }; required = @("hostnames") } },
    @{ name = "create_https_site"; description = "Create a new IIS website <name>.$($BesCfg.Domain) with a DNS record, an SSL certificate from the CA, an HTTPS binding and an HTTP to HTTPS redirect."
       parameters = @{ type = "OBJECT"; properties = @{
            name = @{ type = "STRING"; description = "Lowercase site name, e.g. shop" }
            title = @{ type = "STRING"; description = "Page title" }
            content = @{ type = "STRING"; description = "Plain text for the home page" }
            html = @{ type = "STRING"; description = "Optional complete HTML page instead of content" } }; required = @("name") } },
    @{ name = "add_page"; description = "Add or replace a page on an existing site."
       parameters = @{ type = "OBJECT"; properties = @{
            site = @{ type = "STRING" }; page_name = @{ type = "STRING"; description = "e.g. about" }
            title = @{ type = "STRING" }; content = @{ type = "STRING" }; html = @{ type = "STRING" } }; required = @("site", "page_name") } },
    @{ name = "enable_https_for_site"; description = "Make an existing HTTP site use HTTPS with a certificate from the CA, and redirect HTTP to HTTPS."
       parameters = @{ type = "OBJECT"; properties = @{ site = @{ type = "STRING" } }; required = @("site") } },
    @{ name = "list_sites"; description = "List the IIS websites and their bindings." },
    @{ name = "remove_site"; description = "Remove a website and its DNS record. Destructive: needs confirmed=true after the user says yes."
       parameters = @{ type = "OBJECT"; properties = @{ site = @{ type = "STRING" }; confirmed = @{ type = "BOOLEAN" } }; required = @("site") } },
    @{ name = "revoke_certificate"; description = "Revoke a certificate by serial number and publish a new CRL. Destructive: needs confirmed=true after the user says yes."
       parameters = @{ type = "OBJECT"; properties = @{ serial = @{ type = "STRING" }; reason = @{ type = "STRING"; description = "unspecified, keyCompromise, superseded or cessationOfOperation" }; confirmed = @{ type = "BOOLEAN" } }; required = @("serial") } },
    @{ name = "list_users"; description = "List Active Directory users." },
    @{ name = "list_computers"; description = "List Active Directory computers." }
)

function Invoke-Agent([string]$SessionId, [string]$Message) {
    if (-not $Global:Sessions.ContainsKey($SessionId)) { $Global:Sessions[$SessionId] = New-Object System.Collections.ArrayList }
    $hist = $Global:Sessions[$SessionId]
    if ($hist.Count -gt 40) { $hist.Clear() }
    [void]$hist.Add(@{ role = "user"; parts = @(@{ text = $Message }) })

    $steps = New-Object System.Collections.ArrayList
    $artifacts = New-Object System.Collections.ArrayList
    $models = @(Get-ModelCandidates)
    $mi = 0

    for ($round = 0; $round -lt 8; $round++) {
        $body = @{
            systemInstruction = @{ parts = @(@{ text = $SystemPrompt }) }
            contents = @($hist)
            tools = @(@{ functionDeclarations = $ToolDecls })
        }
        $resp = $null
        while (-not $resp) {
            try { $resp = Invoke-Gemini POST "models/$($models[$mi]):generateContent" $body }
            catch {
                $e = $_.Exception.Message; Write-Log "model $($models[$mi]): $e"
                if (($e -match 'GEMINI (0|404|429|500|503)') -and $mi -lt $models.Count - 1) { $mi++; continue }
                if ($e -match 'GEMINI 429') { throw "The Gemini free quota is used up for now. Wait a minute and try again." }
                if ($e -match 'GEMINI (400|403)' -and $e -match 'API key|API_KEY|permission') { throw "The Gemini API key is not valid. Open Settings and paste a new key." }
                throw "Gemini error: $e"
            }
        }
        $content = $resp.candidates[0].content
        if (-not $content -or -not $content.parts) { return @{ reply = "I could not answer that. Please rephrase."; steps = $steps; artifacts = $artifacts; model = $models[$mi] } }
        [void]$hist.Add($content)

        $calls = @($content.parts | Where-Object { $_.functionCall })
        if (-not $calls.Count) {
            $text = (@($content.parts | Where-Object { $_.text -and -not $_.thought } | ForEach-Object { $_.text }) -join "`n").Trim()
            return @{ reply = $text; steps = $steps; artifacts = $artifacts; model = $models[$mi] }
        }

        $frParts = @()
        foreach ($c in $calls) {
            $fc = $c.functionCall
            Write-Log "tool $($fc.name) $($fc.args | ConvertTo-Json -Compress -Depth 5)"
            $res = Invoke-BesTool $fc.name $fc.args
            if ($res.Download) {
                [void]$artifacts.Add(@{ type = "download"; title = $fc.name; name = $res.Download.name
                    url = "/download/$($res.Download.file)"; password = $res.Download.password; subject = $res.Subject; serial = $res.Serial; validUntil = $res.ValidUntil })
                $res.Download = @{ note = "PFX download link and its password are shown to the user by the app." }
            }
            if ($res.url) { [void]$artifacts.Add(@{ type = "link"; url = $res.url; title = $fc.name }) }
            [void]$steps.Add(@{ tool = $fc.name; args = $fc.args; ok = [bool]$res.ok; error = $res.error })
            $fr = @{ name = $fc.name; response = @{ result = $res } }
            if ($fc.id) { $fr.id = $fc.id }
            $frParts += @{ functionResponse = $fr }
        }
        [void]$hist.Add(@{ role = "user"; parts = $frParts })
    }
    return @{ reply = "I stopped after too many steps. Please try a simpler request."; steps = $steps; artifacts = $artifacts }
}

# ---------------- HTTP server ----------------
function Send-Response($ctx, [int]$Code, [string]$Type, [byte[]]$Bytes, [hashtable]$Headers) {
    $r = $ctx.Response
    $r.StatusCode = $Code
    $r.ContentType = $Type
    $r.Headers.Add("X-Content-Type-Options", "nosniff")
    if ($ctx.Request.IsSecureConnection) { $r.Headers.Add("Strict-Transport-Security", "max-age=31536000") }
    if ($Headers) { foreach ($k in $Headers.Keys) { $r.Headers.Add($k, $Headers[$k]) } }
    $r.ContentLength64 = $Bytes.Length
    $r.OutputStream.Write($Bytes, 0, $Bytes.Length)
    $r.OutputStream.Close()
}
function Send-Json($ctx, $Obj, [int]$Code = 200) {
    Send-Response $ctx $Code "application/json; charset=utf-8" ([Text.Encoding]::UTF8.GetBytes(($Obj | ConvertTo-Json -Depth 20 -Compress)))
}
function Read-Body($ctx) {
    $sr = New-Object IO.StreamReader($ctx.Request.InputStream, [Text.Encoding]::UTF8)
    $t = $sr.ReadToEnd(); $sr.Close()
    if ($t) { return $t | ConvertFrom-Json } else { return [pscustomobject]@{} }
}

$listener = New-Object System.Net.HttpListener
# Only domain administrators may use the assistant (Windows sign-in, Kerberos/NTLM)
$listener.AuthenticationSchemes = [System.Net.AuthenticationSchemes]::IntegratedWindowsAuthentication
$AdminSid = New-Object System.Security.Principal.SecurityIdentifier("$((Get-ADDomain).DomainSID.Value)-512")
$listener.Prefixes.Add("https://$($BesCfg.AIHost):443/")
$listener.Prefixes.Add("http://$($BesCfg.AIHost):80/")
$listener.Start()
Write-Log "BES AI started on https://$($BesCfg.AIHost)/"

while ($listener.IsListening) {
    $ctx = $listener.GetContext()
    $req = $ctx.Request
    $path = $req.Url.AbsolutePath
    try {
        if (-not $req.IsSecureConnection) {
            Send-Response $ctx 301 "text/plain" ([byte[]]@()) @{ Location = "https://$($BesCfg.AIHost)$($req.Url.PathAndQuery)" }
            continue
        }
        $who = $ctx.User
        $isAdmin = $false
        try { $isAdmin = $who -and $who.Identity.IsAuthenticated -and $who.IsInRole($AdminSid) } catch { }
        if (-not $isAdmin -and $path -ne "/ca.cer") {
            Write-Log "denied: $($who.Identity.Name) $path"
            Send-Response $ctx 403 "text/html; charset=utf-8" ([Text.Encoding]::UTF8.GetBytes("<h2>Access denied</h2><p>Only members of Domain Admins in $($BesCfg.Domain) can use the BES AI assistant.</p>"))
            continue
        }
        if ($req.HttpMethod -eq "GET" -and ($path -eq "/" -or $path -eq "/index.html")) {
            Send-Response $ctx 200 "text/html; charset=utf-8" ([IO.File]::ReadAllBytes((Join-Path $WwwDir "index.html")))
        }
        elseif ($req.HttpMethod -eq "GET" -and $path -eq "/ca.cer") {
            $root = Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Subject -like "*CN=$($BesCfg.CAName)*" } | Select-Object -First 1
            Send-Response $ctx 200 "application/pkix-cert" ($root.Export("Cert")) @{ "Content-Disposition" = "attachment; filename=$($BesCfg.CAName).cer" }
        }
        elseif ($req.HttpMethod -eq "GET" -and $path -match '^/download/([a-f0-9]{32}__[A-Za-z0-9._-]+\.pfx)$') {
            $file = Join-Path $BesCfg.OutDir $Matches[1]
            if (Test-Path $file) {
                $name = ($Matches[1] -split "__", 2)[1]
                Send-Response $ctx 200 "application/x-pkcs12" ([IO.File]::ReadAllBytes($file)) @{ "Content-Disposition" = "attachment; filename=$name" }
            } else { Send-Json $ctx @{ error = "File not found" } 404 }
        }
        elseif ($req.HttpMethod -eq "GET" -and $path -eq "/api/status") {
            Send-Json $ctx @{ configured = [bool](Test-Path $SecretFile); user = $who.Identity.Name; host = $BesCfg.AIHost; ca = $BesCfg.CAName; domain = $BesCfg.Domain; model = $(if ($BesCfg.Model) { "$($BesCfg.Model)" } else { "$(@($Global:ModelList)[0])" }) }
        }
        elseif ($req.HttpMethod -eq "POST" -and $path -eq "/api/setup") {
            $b = Read-Body $ctx
            if (-not $b.key -or $b.key.Length -lt 20) { Send-Json $ctx @{ ok = $false; error = "That does not look like an API key." } 400; continue }
            Set-ApiKey $b.key; $Global:ModelList = @()
            try { $m = @(Get-ModelCandidates); Send-Json $ctx @{ ok = $true; model = $m[0] } }
            catch { Send-Json $ctx @{ ok = $false; error = $_.Exception.Message } 400 }
        }
        elseif ($req.HttpMethod -eq "POST" -and $path -eq "/api/chat") {
            $b = Read-Body $ctx
            if (-not (Test-Path $SecretFile)) { Send-Json $ctx @{ error = "Add a Gemini API key first." } 400; continue }
            $sid = if ($b.session -match '^[A-Za-z0-9-]{8,64}$') { $b.session } else { "default" }
            Write-Log "chat by $($who.Identity.Name)"
            $msg = "$($b.message)"; if ($msg.Length -gt 4000) { $msg = $msg.Substring(0, 4000) }
            if ($b.lang -eq "en") { $msg = "[Interface language: English - reply in English] " + $msg }
            else { $msg = "[Interface language: Arabic - reply in Arabic] " + $msg }
            try { Send-Json $ctx (Invoke-Agent $sid $msg) }
            catch { Send-Json $ctx @{ error = $_.Exception.Message } 500 }
        }
        elseif ($req.HttpMethod -eq "POST" -and $path -eq "/api/reset") {
            $b = Read-Body $ctx
            if ($b.session) { $Global:Sessions.Remove("$($b.session)") }
            Send-Json $ctx @{ ok = $true }
        }
        else { Send-Json $ctx @{ error = "Not found" } 404 }
    } catch {
        Write-Log "request error: $($_.Exception.Message)"
        try { Send-Json $ctx @{ error = $_.Exception.Message } 500 } catch { }
    }
}
