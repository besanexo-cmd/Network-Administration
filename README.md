# BES AI — AI Certificate Assistant for Active Directory 🔒

**BES AI** is a chat assistant (Google **Gemini**) that runs an **Enterprise Root Certification Authority** on Windows Server.
You ask in **Arabic or English** and it does the work on the server:

- issues **User**, **Computer** and **SSL/TLS** certificates (PFX download + password)
- creates **websites and pages that are HTTPS automatically**: DNS record + certificate from the CA + IIS HTTPS binding + HTTP→HTTPS redirect
- turns an existing HTTP site into HTTPS
- lists, checks and **revokes** certificates (and publishes a new CRL)
- shows CA status, published templates, IIS sites, users and computers

> Network Administration course project — Hebron University, Faculty of Technology. Tested on the lab domain `bes.ad` (Windows Server 2025).

## How it is built
| Part | What it does |
|---|---|
| `Setup-BesAI.ps1` | Installs AD CS (Enterprise Root CA `BES-Root-CA`) and IIS, creates the templates `BESWebServer`, `BESUser`, `BESComputer`, issues the certificate for `ai.<domain>`, configures Windows sign-in, registers the server as a startup task |
| `Start-BesAI.ps1` | HTTPS chat server (HttpListener + Windows authentication) and the Gemini function-calling agent |
| `BesAI.Tools.ps1` | The **only** 13 actions the AI may perform, each with validated input |
| `www/index.html` | Chat page (AR/EN, translate button, download cards) |
| `config.json` | Domain, server IP, CA name, template names, model |

## Security design
- The AI never runs free PowerShell: it can only call the whitelisted tools in `BesAI.Tools.ps1`
- Every input is validated (names, hosts, serial numbers)
- Destructive actions (remove site, revoke certificate) need the user's explicit confirmation
- Only members of **Domain Admins** can open the page (Kerberos/NTLM)
- PFX passwords are shown to the user only, never sent to the AI
- The Gemini key is stored encrypted with DPAPI; every action is written to `logs/audit.log`

## Install (on the domain controller, PowerShell as Administrator)
1. Copy this folder to `C:\BES-AI` and edit `config.json` for your domain (Domain, DomainDN, NetBIOS, ServerIP, CAName, AIHost)
2. Run:
   ```powershell
   Set-ExecutionPolicy RemoteSigned -Scope Process -Force
   Get-ChildItem C:\BES-AI -Recurse -Filter *.ps1 | Unblock-File
   C:\BES-AI\Setup-BesAI.ps1
   ```
   It asks once for the Administrator password (the AI server runs as that account).
3. Open `https://ai.<domain>` in Edge on the server
4. Paste a Gemini API key from https://aistudio.google.com/apikey

## Run it on your own domain and IP 🌐
The project was built on the lab domain `bes.ad` (server IP `192.168.31.128`). To run it on **your** server, change **only `config.json`** before running the setup:

```json
{
  "Domain": "school.local",
  "DomainDN": "DC=school,DC=local",
  "NetBIOS": "SCHOOL",
  "ServerIP": "192.168.10.5",
  "CAName": "SCHOOL-Root-CA",
  "AIHost": "ai.school.local",
  "SitesRoot": "C:\\inetpub\\bes-sites",
  "OutDir": "C:\\BES-AI\\out",
  "Model": "gemini-3.1-flash-lite",
  "Templates": { "WebServer": "BESWebServer", "User": "BESUser", "Computer": "BESComputer" }
}
```

| Field | What to put | How to find it |
|---|---|---|
| `Domain` | your Active Directory domain name | `(Get-ADDomain).DNSRoot` |
| `DomainDN` | the same name split into `DC=` parts | `(Get-ADDomain).DistinguishedName` |
| `NetBIOS` | short domain name | `(Get-ADDomain).NetBIOSName` |
| `ServerIP` | IPv4 address of the server (the domain controller) | `ipconfig` → IPv4 Address |
| `CAName` | any name for your Certification Authority | your choice, e.g. `SCHOOL-Root-CA` |
| `AIHost` | the address of the AI page: `ai.` + your domain | `ai.<Domain>` |

Then run `Setup-BesAI.ps1` as shown above. It creates the DNS record `ai.<Domain> → ServerIP`, the CA, the certificate and the HTTPS server for **your** names.

**Open the AI from another computer**
1. The computer must use the server as its **DNS server** (or add a line to `C:\Windows\System32\drivers\etc\hosts`: `192.168.10.5  ai.school.local`).
2. Domain computers trust the CA automatically. A computer **outside** the domain must install the Root CA certificate: open `https://ai.<Domain>/ca.cer`, then install it into **Trusted Root Certification Authorities**.
3. Sign in with a **Domain Admins** account, then open `https://ai.<Domain>`.

### بالعربي: كيف تشغّله على الدومين والـ IP تبعك
1. افتح ملف **`config.json`** بـ Notepad، وغيّر بس هدول:
   - **`Domain`**: اسم الدومين تبعك، مثلًا `school.local`.
   - **`DomainDN`**: نفس الاسم مقسّم: `DC=school,DC=local`.
   - **`NetBIOS`**: الاسم القصير، مثلًا `SCHOOL`. بتعرفه بالأمر `(Get-ADDomain).NetBIOSName`.
   - **`ServerIP`**: الـ IP تبع السيرفر. بتعرفه من `ipconfig`.
   - **`CAName`**: أي اسم للـ CA، مثلًا `SCHOOL-Root-CA`.
   - **`AIHost`**: `ai.` + اسم الدومين، مثلًا `ai.school.local`.
2. احفظ الملف، وشغّل `Setup-BesAI.ps1`. هو لحاله بيعمل سجل الـ DNS والـ CA والشهادة والصفحة على الأسماء الجديدة.
3. افتح من السيرفر `https://ai.<الدومين تبعك>` والصق مفتاح Gemini.
4. **من جهاز ثاني:** لازم الجهاز يستعمل السيرفر كـ DNS، أو تضيف بملف `hosts` سطر: `IP-السيرفر  ai.<الدومين>`. وإذا الجهاز مش بالدومين، نزّل شهادة الـ CA من `https://ai.<الدومين>/ca.cer` وثبّتها بـ **Trusted Root Certification Authorities**. وادخل بحساب من **Domain Admins**.

## Example requests
- `أضف موقع اسمه news وخليه HTTPS` — *Add a site called news and make it HTTPS*
- `ضيف صفحة contact لموقع news`
- `اعمل شهادة SSL للاسمين mail و webmail`
- `اعمل شهادة User لسارة عمر`
- `الغي شهادة mail.bes.ad لأنه مفتاحها انكشف` (asks for confirmation)

## Credits
`modules/ADCSTemplate` — PowerShell module by Ashley McGlone (MIT licence, see its LICENSE file).
"# Network-Administration" 
