BES AI - Certificate Assistant for the bes.ad domain
====================================================
An AI chat (Google Gemini) that runs an Enterprise Root CA on Windows Server:
 - issues User, Computer and SSL certificates
 - creates websites/pages that are HTTPS automatically (DNS + certificate + IIS + HTTP->HTTPS redirect)
 - lists and revokes certificates
The AI can ONLY call the 13 tools in BesAI.Tools.ps1 (no free PowerShell), every
input is validated, destructive actions need the user's confirmation, only Domain
Admins can sign in, and every action is logged in logs\audit.log.

INSTALL (on the domain controller, PowerShell as BES\Administrator)
  1. Copy this folder to C:\BES-AI
  2. Set-ExecutionPolicy RemoteSigned -Scope Process -Force
     Get-ChildItem C:\BES-AI -Recurse -Filter *.ps1 | Unblock-File
     C:\BES-AI\Setup-BesAI.ps1
     (it asks for the Administrator password once: the AI server runs as that account)
  3. Open https://ai.bes.ad in Edge on the server
  4. Paste a Gemini API key from https://aistudio.google.com/apikey

FILES
  Setup-BesAI.ps1    AD CS (BES-Root-CA), IIS, templates BESWebServer/BESUser/BESComputer, ai.bes.ad cert, startup task
  Start-BesAI.ps1    HTTPS chat server + Gemini function calling
  BesAI.Tools.ps1    the only actions the AI may perform
  www\index.html     chat page
  config.json        domain, IP, CA name, templates
  modules\ADCSTemplate  template helper (MIT licence, Ashley McGlone)
  logs\              setup.log, server.log, audit.log
  out\               issued PFX files
