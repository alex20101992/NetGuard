#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Instalează NetGuard Agent ca serviciu Windows (LocalSystem, pornire automată, repornire la eșec).

.EXAMPLE
  .\install-agent.ps1 -ServerUrl https://netguard.firma.local:5443 -EnrollmentToken <token> -ServerCaSha256 <amprenta CA>

.NOTES
  Pentru distribuire în masă (GPO / Intune) folosește installer-ul MSI (installer/NetGuard.Agent.Installer).
  Rulează din folderul care conține NetGuard.Agent.exe publicat (vezi README), sau dă -SourceDir.
#>
param(
    [Parameter(Mandatory)] [string] $ServerUrl,
    [Parameter(Mandatory)] [string] $EnrollmentToken,
    [string] $ServerCertSha256 = "",
    [string] $ServerCaSha256 = "",
    [string] $SourceDir = (Join-Path $PSScriptRoot "..\publish\agent"),
    [string] $InstallDir = "$env:ProgramFiles\NetGuard\Agent",
    [switch] $AllowInsecureHttp
)

$ErrorActionPreference = "Stop"
$ServiceName = "NetGuardAgent"

if (-not (Test-Path (Join-Path $SourceDir "NetGuard.Agent.exe"))) {
    throw "Nu găsesc NetGuard.Agent.exe în $SourceDir. Publică întâi agentul (vezi README)."
}

if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
    Write-Host "Opresc serviciul existent..."
    Stop-Service $ServiceName -Force -ErrorAction SilentlyContinue
}

Write-Host "Copiez fișierele în $InstallDir..."
New-Item -ItemType Directory -Force $InstallDir | Out-Null
Copy-Item -Path (Join-Path $SourceDir "*") -Destination $InstallDir -Recurse -Force

# Configurare
$configPath = Join-Path $InstallDir "appsettings.json"
$config = Get-Content $configPath -Raw | ConvertFrom-Json
$config.NetGuard.ServerUrl = $ServerUrl
$config.NetGuard.EnrollmentToken = $EnrollmentToken
$config.NetGuard.ServerCertSha256 = $ServerCertSha256
$config.NetGuard | Add-Member -NotePropertyName ServerCaSha256 -NotePropertyValue $ServerCaSha256 -Force
$config.NetGuard.AllowInsecureHttp = [bool]$AllowInsecureHttp
$config | ConvertTo-Json -Depth 10 | Set-Content $configPath -Encoding utf8

# Doar SYSTEM și Administrators pot modifica folderul (configurația conține tokenul de înrolare)
icacls $InstallDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" | Out-Null
icacls $configPath /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" | Out-Null

$exe = Join-Path $InstallDir "NetGuard.Agent.exe"
if (-not (Get-Service $ServiceName -ErrorAction SilentlyContinue)) {
    Write-Host "Creez serviciul $ServiceName..."
    New-Service -Name $ServiceName -BinaryPathName "`"$exe`"" -DisplayName "NetGuard Agent" `
        -Description "Monitorizare și control al traficului de rețea (NetGuard)" -StartupType Automatic | Out-Null
}

# Repornire automată la eșec: 5s, 10s, 30s
sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null
sc.exe failureflag $ServiceName 1 | Out-Null

Start-Service $ServiceName
Write-Host "NetGuard Agent instalat și pornit. Verifică stația în dashboard (Stații)." -ForegroundColor Green
