<#
.SYNOPSIS
  NetGuard - configurare și pornire a serverului cu Docker Desktop (Windows).

.DESCRIPTION
  Creează .env cu parole aleatoare (dacă nu există), construiește imaginea, pornește serverul și PostgreSQL,
  deschide porturile în Windows Firewall (dacă rulezi ca administrator) și afișează adresa dashboard-ului
  și comanda de instalare a agenților.

.EXAMPLE
  .\setup.ps1                      # IP-ul detectat automat
  .\setup.ps1 -ServerIp 192.168.1.10
  .\setup.ps1 -Force               # regenerează .env (parole noi - doar pentru o instalare nouă)
#>
param(
    [string] $ServerIp = "",
    [switch] $Force
)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { throw "Docker nu e instalat: https://docs.docker.com/desktop/setup/install/windows-install/" }
docker compose version | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Docker Compose v2 lipsește sau Docker Desktop nu e pornit." }

function New-Secret([int] $Length) {
    $chars = [char[]]"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    $bytes = New-Object byte[] $Length
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
}
function Get-LanIp {
    $cfg = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq "Up" } | Select-Object -First 1
    if ($cfg) { return $cfg.IPv4Address[0].IPAddress }
    return ""
}
function Read-DotEnv([string] $Path) {
    $h = @{}
    foreach ($line in [IO.File]::ReadAllLines($Path)) {
        if ($line -match '^\s*([A-Z_]+)=(.*)$') { $h[$Matches[1]] = $Matches[2] }
    }
    return $h
}
$utf8 = New-Object Text.UTF8Encoding($false)   # fără BOM: docker compose nu acceptă BOM în .env
$envPath = Join-Path $PSScriptRoot ".env"

if (-not (Test-Path $envPath) -or $Force) {
    if (-not $ServerIp) { $ServerIp = Get-LanIp }
    if (-not $ServerIp) { $ServerIp = Read-Host "IP-ul acestui calculator în rețeaua locală" }
    $admin = New-Secret 20
    $tz = "UTC"
    try {
        $iana = ""
        if ([TimeZoneInfo]::TryConvertWindowsIdToIanaId([TimeZoneInfo]::Local.Id, [ref]$iana)) { $tz = $iana }
    } catch { $tz = "UTC" }   # Windows PowerShell 5.1 (.NET Framework) nu are conversia: setează TZ manual în .env
    $content = @(
        "SERVER_IP=$ServerIp",
        "SERVER_NAME=$($env:COMPUTERNAME.ToLower())",
        "ADMIN_PASSWORD=$admin",
        "ENROLLMENT_TOKEN=$(New-Secret 40)",
        "POSTGRES_PASSWORD=$(New-Secret 32)",
        "DASHBOARD_PORT=8443",
        "AGENT_PORT=5443",
        "RETENTION_DAYS=30",
        "TZ=$tz",
        "REQUIRE_AGENT_CERTIFICATE=false",
        "GEOIP_ENABLED=true",
        "CATEGORIES_ENABLED=true",
        "THREATINTEL_ENABLED=true"
    ) -join "`n"
    [IO.File]::WriteAllText($envPath, $content + "`n", $utf8)
    Write-Host "Am creat .env (IP: $ServerIp). Parola admin: $admin   <- noteaz-o, apoi schimb-o din dashboard." -ForegroundColor Yellow
}
elseif ($ServerIp) {
    $lines = [IO.File]::ReadAllLines($envPath) | ForEach-Object { if ($_ -like "SERVER_IP=*") { "SERVER_IP=$ServerIp" } else { $_ } }
    [IO.File]::WriteAllText($envPath, ($lines -join "`n") + "`n", $utf8)
    Write-Host "SERVER_IP actualizat în .env: $ServerIp"
}
$cfg = Read-DotEnv $envPath
$dash = if ($cfg.DASHBOARD_PORT) { $cfg.DASHBOARD_PORT } else { "8443" }
$agentPort = if ($cfg.AGENT_PORT) { $cfg.AGENT_PORT } else { "5443" }

# Windows Firewall (doar ca administrator)
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($isAdmin) {
    foreach ($p in @($dash, $agentPort)) {
        if (-not (Get-NetFirewallRule -DisplayName "NetGuard TCP $p" -ErrorAction SilentlyContinue)) {
            New-NetFirewallRule -DisplayName "NetGuard TCP $p" -Direction Inbound -Protocol TCP -LocalPort $p -Action Allow -Profile Domain,Private | Out-Null
            Write-Host "Firewall: portul TCP $p deschis (rețele de domeniu / private)."
        }
    }
} else {
    Write-Host "Nu rulezi ca administrator: deschide manual în firewall porturile TCP $dash și $agentPort (vezi docs/INSTALL-SERVER.md)." -ForegroundColor Yellow
}
# Regulile sunt pentru rețele Domeniu / Privat: pe o rețea „Public” Windows blochează în continuare porturile
$publicNets = Get-NetConnectionProfile -ErrorAction SilentlyContinue | Where-Object { $_.NetworkCategory -eq "Public" }
foreach ($n in $publicNets) {
    Write-Host "ATENȚIE: rețeaua „$($n.Name)” ($($n.InterfaceAlias)) e de tip Public - Windows blochează porturile $dash și $agentPort pe ea." -ForegroundColor Yellow
    Write-Host "         Dacă e rețeaua internă a organizației, fă-o Privată (PowerShell ca administrator):" -ForegroundColor Yellow
    Write-Host "           Set-NetConnectionProfile -InterfaceAlias `"$($n.InterfaceAlias)`" -NetworkCategory Private" -ForegroundColor Yellow
}

Write-Host "Construiesc și pornesc NetGuard (prima dată durează câteva minute)..."
docker compose up -d --build
if ($LASTEXITCODE -ne 0) { throw "docker compose up a eșuat." }

# Certificatul serverului e emis de CA internă NetGuard: pentru verificările locale de aici îl acceptăm
if (-not ("NgTrustAll" -as [type])) {
    Add-Type @"
using System.Net; using System.Security.Cryptography.X509Certificates;
public class NgTrustAll : ICertificatePolicy { public bool CheckValidationResult(ServicePoint s, X509Certificate c, WebRequest r, int p) { return true; } }
"@
}
[Net.ServicePointManager]::CertificatePolicy = New-Object NgTrustAll
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

Write-Host -NoNewline "Aștept serverul"
$ok = $false
for ($i = 0; $i -lt 90; $i++) {
    try { $null = Invoke-WebRequest "https://127.0.0.1:$dash/api/health" -UseBasicParsing -TimeoutSec 3; $ok = $true; break }
    catch { Write-Host -NoNewline "."; Start-Sleep 2 }
}
if (-not $ok) { Write-Host ""; throw "Serverul nu răspunde. Vezi: docker compose logs server" }
Write-Host " - gata."

$ca = (Invoke-WebRequest "https://127.0.0.1:$agentPort/api/agent/ca" -UseBasicParsing).Content
$sha = -join ([Security.Cryptography.SHA256]::Create().ComputeHash([byte[]]$ca) | ForEach-Object { $_.ToString("X2") })
# Depozitul GitHub din care stațiile descarcă agentul (din „git remote”, altfel proiectul original)
$repo = "alex20101992/NetGuard"
try { $r = (git remote get-url origin 2>$null); if ($r -match 'github\.com[:/](.+?)(\.git)?$') { $repo = $Matches[1] } } catch { }

Write-Host ""
Write-Host "=======================================================================" -ForegroundColor Green
Write-Host " NetGuard rulează." -ForegroundColor Green
Write-Host ""
Write-Host " Dashboard:   https://$($cfg.SERVER_IP):$dash"
Write-Host "              utilizator: admin   parola: ADMIN_PASSWORD din .env"
Write-Host "              (browserul avertizează: certificatul e emis de CA internă NetGuard)"
Write-Host ""
Write-Host " Agenți:      https://$($cfg.SERVER_IP):$agentPort"
Write-Host " Amprenta CA: $sha"
Write-Host ""
Write-Host " Instalare agent pe o stație Windows - PowerShell deschis CA ADMINISTRATOR pe stație, o singură comandă"
Write-Host " (descarcă agentul din GitHub Releases, verifică serverul și instalează; stația NU are nevoie de .NET):"
Write-Host ""
Write-Host "   [Net.ServicePointManager]::SecurityProtocol='Tls12'; & ([scriptblock]::Create((irm https://github.com/$repo/releases/latest/download/install-netguard-agent.ps1))) -ServerUrl https://$($cfg.SERVER_IP):$agentPort -EnrollmentToken $($cfg.ENROLLMENT_TOKEN) -ServerCaSha256 $sha" -ForegroundColor Yellow
Write-Host ""
Write-Host " Fără internet pe stație (NetGuardAgent.msi copiat pe stick / partajare), cmd ca administrator:"
Write-Host "   msiexec /i NetGuardAgent.msi /qn SERVERURL=https://$($cfg.SERVER_IP):$agentPort ENROLLMENTTOKEN=$($cfg.ENROLLMENT_TOKEN) SERVERCASHA256=$sha"
Write-Host "=======================================================================" -ForegroundColor Green
