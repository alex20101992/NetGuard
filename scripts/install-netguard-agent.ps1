<#
.SYNOPSIS
  Instaleaza (sau dezinstaleaza) agentul NetGuard pe o statie Windows - fara .NET, fara cod sursa.

.DESCRIPTION
  Ruleaza in PowerShell deschis CA ADMINISTRATOR pe statie. Scriptul:
    1. verifica statia (Windows x64, drepturi de administrator) si datele de conectare;
    2. verifica legatura cu serverul NetGuard si ca amprenta CA corespunde serverului (protectie anti-MITM);
    3. descarca NetGuardAgent.msi din GitHub Releases (sau foloseste un MSI dat cu -MsiPath / -MsiUrl)
       si ii verifica amprenta SHA-256;
    4. instaleaza MSI-ul silentios cu datele de conectare si asteapta pornirea serviciului NetGuardAgent.
  Statia apare apoi in dashboard (Statii) in cateva secunde.

  Datele de conectare: afisate de setup.sh / setup.ps1 pe server, sau din dashboard:
    -ServerUrl       https://<IP-server>:5443
    -EnrollmentToken Setari -> Token de inrolare
    -ServerCaSha256  Integrari -> mTLS (amprenta CA)

.EXAMPLE
  # Direct de pe GitHub (o singura linie, PowerShell ca administrator):
  [Net.ServicePointManager]::SecurityProtocol = 'Tls12'
  & ([scriptblock]::Create((irm https://github.com/alex20101992/NetGuard/releases/latest/download/install-netguard-agent.ps1))) -ServerUrl https://192.168.1.10:5443 -EnrollmentToken TOKEN -ServerCaSha256 AMPRENTA

.EXAMPLE
  # Statie fara internet: MSI-ul si scriptul copiate de pe stick / partajare
  .\install-netguard-agent.ps1 -MsiPath \\server\share\NetGuardAgent.msi -ServerUrl https://192.168.1.10:5443 -EnrollmentToken TOKEN -ServerCaSha256 AMPRENTA

.EXAMPLE
  # Doar verificare (nu instaleaza nimic)
  .\install-netguard-agent.ps1 -ServerUrl https://192.168.1.10:5443 -EnrollmentToken TOKEN -ServerCaSha256 AMPRENTA -DryRun

.EXAMPLE
  # Dezinstalare
  .\install-netguard-agent.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [string] $ServerUrl = "",
    [string] $EnrollmentToken = "",
    [string] $ServerCaSha256 = "",
    # MSI local (stick, partajare). Daca lipseste, e descarcat.
    [string] $MsiPath = "",
    # Adresa de descarcare a MSI-ului (implicit: ultimul GitHub Release al proiectului)
    [string] $MsiUrl = "",
    # Depozitul GitHub (proprietar/nume) din care se descarca MSI-ul
    [string] $Repo = "alex20101992/NetGuard",
    # Versiunea din GitHub Releases (ex. 0.11.1); implicit ultima
    [string] $Version = "",
    [switch] $Uninstall,
    [switch] $DryRun
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"   # descarcari mult mai rapide in Windows PowerShell 5.1
$ServiceName = "NetGuardAgent"

function Write-Step([string] $Text) { Write-Host "`n>> $Text" -ForegroundColor Cyan }
function Write-Ok([string] $Text) { Write-Host "   OK  $Text" -ForegroundColor Green }
function Stop-Install([string] $Text) {
    Write-Host "`nEROARE: $Text" -ForegroundColor Red
    # Intr-un scriptblock rulat cu irm | iex, "exit" ar inchide fereastra: aruncam o eroare
    throw "Instalarea NetGuard a fost oprita."
}

# ---------------------------------------------------------------------------------------------- verificari statie
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $DryRun) { Stop-Install "Ruleaza PowerShell CA ADMINISTRATOR (clic dreapta pe PowerShell -> Run as administrator)." }
if (-not $isAdmin) { Write-Host "   (DryRun fara drepturi de administrator: doar verificari)" -ForegroundColor Yellow }
if (-not [Environment]::Is64BitOperatingSystem) { Stop-Install "Agentul NetGuard necesita Windows pe 64 de biti." }
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

function Get-InstalledAgent {
    $keys = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
    Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq "NetGuard Agent" } | Select-Object -First 1
}

# ---------------------------------------------------------------------------------------------- dezinstalare
if ($Uninstall) {
    $app = Get-InstalledAgent
    if (-not $app) { Write-Host "NetGuard Agent nu este instalat (prin MSI) pe aceasta statie."; return }
    Write-Step "Dezinstalez NetGuard Agent $($app.DisplayVersion)"
    if ($DryRun) { Write-Host "   (DryRun) msiexec /x $($app.PSChildName) /qn"; return }
    $p = Start-Process msiexec.exe -ArgumentList "/x", $app.PSChildName, "/qn", "/norestart" -Wait -PassThru
    if ($p.ExitCode -notin 0, 3010) { Stop-Install "msiexec /x a terminat cu codul $($p.ExitCode)." }
    Write-Ok "Agentul a fost dezinstalat (filtrele, filtrul DNS si politicile lui au fost eliminate)."
    Write-Host "   In dashboard poti revoca statia: Statii -> statia -> Revoca."
    return
}

# ---------------------------------------------------------------------------------------------- date de conectare
Write-Step "Verific datele de conectare"
if (-not $ServerUrl) { $ServerUrl = Read-Host "Adresa serverului (ex. https://192.168.1.10:5443)" }
if (-not $EnrollmentToken) { $EnrollmentToken = Read-Host "Tokenul de inrolare (dashboard -> Setari)" }
if (-not $ServerCaSha256) { $ServerCaSha256 = Read-Host "Amprenta CA (dashboard -> Integrari -> mTLS)" }

$ServerUrl = $ServerUrl.Trim().TrimEnd("/")
if ($ServerUrl -notmatch '^https?://') { $ServerUrl = "https://$ServerUrl" }
try { $uri = [Uri] $ServerUrl } catch { Stop-Install "Adresa serverului nu e valida: $ServerUrl" }
if ($uri.Scheme -ne "https") { Stop-Install "Adresa serverului trebuie sa fie https://... (ex. https://192.168.1.10:5443)." }
if ($uri.IsDefaultPort) { $ServerUrl = "https://$($uri.Host):5443"; $uri = [Uri] $ServerUrl }
$EnrollmentToken = $EnrollmentToken.Trim()
if ($EnrollmentToken.Length -lt 8) { Stop-Install "Tokenul de inrolare lipseste sau e prea scurt." }
$ServerCaSha256 = ($ServerCaSha256 -replace '[\s:-]', '').ToUpperInvariant()
if ($ServerCaSha256 -notmatch '^[0-9A-F]{64}$') { Stop-Install "Amprenta CA trebuie sa aiba 64 de caractere hexazecimale (dashboard -> Integrari -> mTLS)." }
Write-Ok "Server: $ServerUrl"

# ---------------------------------------------------------------------------------------------- legatura cu serverul
Write-Step "Verific legatura cu serverul $($uri.Host):$($uri.Port)"
$tcp = New-Object Net.Sockets.TcpClient
try {
    $ar = $tcp.BeginConnect($uri.Host, $uri.Port, $null, $null)
    if (-not $ar.AsyncWaitHandle.WaitOne(5000) -or -not $tcp.Connected) {
        Stop-Install ("Serverul nu raspunde pe $($uri.Host):$($uri.Port).`n" +
            "   Cel mai des: portul $($uri.Port) nu e deschis in firewall-ul CALCULATORULUI-SERVER. Pe server, PowerShell ca administrator:`n" +
            "     New-NetFirewallRule -DisplayName `"NetGuard agenti $($uri.Port)`" -Direction Inbound -Protocol TCP -LocalPort $($uri.Port) -Action Allow -Profile Domain,Private`n" +
            "   Verifica si: IP-ul serverului, ca serverul ruleaza (docker compose ps), firewall-ul retelei / antivirusului.")
    }
} finally { $tcp.Close() }
Write-Ok "Portul $($uri.Port) e accesibil"

# Amprenta CA: descarcam certificatul CA public al serverului si il comparam (certificatul HTTPS e emis chiar de aceasta CA,
# deci aici nu il putem valida inca - de aceea comparam amprenta, exact ca agentul la inrolare)
if (-not ("NgCaFetch" -as [type])) {
    # Cerere HTTPS minima, compilata (functioneaza la fel in Windows PowerShell 5.1 si PowerShell 7)
    Add-Type -TypeDefinition @"
using System; using System.IO; using System.Net.Security; using System.Net.Sockets; using System.Security.Authentication; using System.Text;
public static class NgCaFetch {
    public static byte[] Get(string host, int port, string path) {
        using (var tcp = new TcpClient()) {
            tcp.ReceiveTimeout = 10000; tcp.SendTimeout = 10000;
            tcp.Connect(host, port);
            using (var ssl = new SslStream(tcp.GetStream(), false, (s, c, ch, e) => true)) {
                ssl.AuthenticateAsClient(host, null, SslProtocols.Tls12, false);
                var req = Encoding.ASCII.GetBytes("GET " + path + " HTTP/1.1\r\nHost: " + host + ":" + port + "\r\nConnection: close\r\n\r\n");
                ssl.Write(req); ssl.Flush();
                var ms = new MemoryStream(); ssl.CopyTo(ms);
                var all = ms.ToArray();
                for (int i = 0; i + 3 < all.Length; i++)
                    if (all[i] == 13 && all[i + 1] == 10 && all[i + 2] == 13 && all[i + 3] == 10) {
                        var head = Encoding.ASCII.GetString(all, 0, i);
                        if (!head.StartsWith("HTTP/1.1 200")) throw new Exception(head.Split('\r')[0]);
                        var body = new byte[all.Length - i - 4];
                        Array.Copy(all, i + 4, body, 0, body.Length);
                        return body;
                    }
                throw new Exception("raspuns HTTP invalid");
            }
        }
    }
}
"@
}
try {
    $caBytes = [NgCaFetch]::Get($uri.Host, $uri.Port, "/api/agent/ca")
    $actual = -join ([Security.Cryptography.SHA256]::Create().ComputeHash($caBytes) | ForEach-Object { $_.ToString("X2") })
} catch { Stop-Install "Nu pot citi certificatul CA de la $ServerUrl/api/agent/ca : $($_.Exception.Message)" }
if ($actual -ne $ServerCaSha256) {
    Stop-Install "Amprenta CA NU corespunde serverului! Asteptat: $ServerCaSha256, serverul are: $actual. Verifica amprenta in dashboard (Integrari -> mTLS) - sau adresa e a altui server."
}
Write-Ok "Serverul este cel asteptat (amprenta CA corespunde)"

# ---------------------------------------------------------------------------------------------- MSI
$work = Join-Path $env:TEMP "NetGuardInstall"
New-Item -ItemType Directory -Force $work | Out-Null
$expectedHash = $null

if ($MsiPath) {
    Write-Step "Folosesc MSI-ul local: $MsiPath"
    if (-not (Test-Path $MsiPath)) { Stop-Install "Nu gasesc fisierul $MsiPath" }
    $msi = (Resolve-Path $MsiPath).ProviderPath
    $shaFile = "$msi.sha256"
    if (Test-Path $shaFile) { $expectedHash = ((Get-Content $shaFile -Raw).Trim() -split '\s+')[0] }
} else {
    if (-not $MsiUrl) {
        $base = if ($Version) { "https://github.com/$Repo/releases/download/v$($Version.TrimStart('v'))" } else { "https://github.com/$Repo/releases/latest/download" }
        $MsiUrl = "$base/NetGuardAgent.msi"
    }
    Write-Step "Descarc agentul: $MsiUrl"
    $msi = Join-Path $work "NetGuardAgent.msi"
    try { Invoke-WebRequest $MsiUrl -OutFile $msi -UseBasicParsing }
    catch {
        Stop-Install ("Descarcarea a esuat: $($_.Exception.Message)`n" +
            "   Statia are acces la internet? Depozitul $Repo e public si are un Release cu NetGuardAgent.msi?`n" +
            "   Alternativ: copiaza MSI-ul pe statie si foloseste -MsiPath C:\cale\NetGuardAgent.msi")
    }
    try {
        # GitHub serveste fisierele din Releases ca binare: Content poate fi byte[] (Windows PowerShell 5.1)
        $c = (Invoke-WebRequest "$MsiUrl.sha256" -UseBasicParsing).Content
        if ($c -is [byte[]]) { $c = [Text.Encoding]::ASCII.GetString($c) }
        $expectedHash = ([string]$c).Trim() -split '\s+' | Select-Object -First 1
    } catch { $expectedHash = $null }
}

$hash = (Get-FileHash $msi -Algorithm SHA256).Hash
if ($expectedHash) {
    if ($hash -ne $expectedHash.ToUpperInvariant()) { Stop-Install "Amprenta MSI-ului nu corespunde fisierului .sha256 (descarcare corupta sau modificata)." }
    Write-Ok "MSI verificat (SHA-256 $($hash.Substring(0, 16))...)"
} else {
    Write-Host "   Atentie: nu exista fisier .sha256 pentru MSI; amprenta lui este $hash" -ForegroundColor Yellow
}
$sig = Get-AuthenticodeSignature $msi
if ($sig.Status -eq "Valid") { Write-Ok "Semnat digital de: $($sig.SignerCertificate.Subject)" }

# ---------------------------------------------------------------------------------------------- instalare
$existing = Get-InstalledAgent
$action = if ($existing) { "Actualizez NetGuard Agent (instalat: $($existing.DisplayVersion))" } else { "Instalez NetGuard Agent" }
Write-Step $action
$log = Join-Path $work "netguard-install.log"
$msiArgs = @("/i", "`"$msi`"", "/qn", "/norestart", "/l*v", "`"$log`"",
    "SERVERURL=`"$ServerUrl`"", "ENROLLMENTTOKEN=`"$EnrollmentToken`"", "SERVERCASHA256=$ServerCaSha256")
if ($DryRun) {
    Write-Host "   (DryRun) msiexec $(($msiArgs -join ' ') -replace [regex]::Escape($EnrollmentToken), '********')"
    if (-not $MsiPath) { Remove-Item $msi -Force -ErrorAction SilentlyContinue }
    Write-Host "`nVerificare terminata: totul e pregatit, nimic nu a fost instalat (DryRun)." -ForegroundColor Green
    return
}
$p = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
switch ($p.ExitCode) {
    0 { }
    3010 { Write-Host "   Windows cere o repornire pentru finalizare." -ForegroundColor Yellow }
    1603 { Stop-Install "Instalarea a esuat (1603). Detalii: $log" }
    1618 { Stop-Install "Alta instalare ruleaza acum (1618). Incearca din nou peste cateva minute." }
    default { Stop-Install "msiexec a terminat cu codul $($p.ExitCode). Detalii: $log" }
}
Write-Ok "MSI instalat"

Write-Step "Astept pornirea serviciului $ServiceName"
$svc = $null
for ($i = 0; $i -lt 30; $i++) {
    $svc = Get-Service $ServiceName -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq "Running") { break }
    Start-Sleep 1
}
if (-not $svc -or $svc.Status -ne "Running") { Stop-Install "Serviciul $ServiceName nu a pornit. Vezi Event Viewer -> Windows Logs -> Application (sursa NetGuard)." }
Write-Ok "Serviciul ruleaza"

# Mesajele agentului din ultimele minute (inrolare, erori)
Start-Sleep 5
$events = Get-WinEvent -FilterHashtable @{ LogName = "Application"; ProviderName = "NetGuard*"; StartTime = (Get-Date).AddMinutes(-3) } -MaxEvents 5 -ErrorAction SilentlyContinue
foreach ($e in $events) {
    $color = if ($e.LevelDisplayName -match "Error|Eroare") { "Red" } elseif ($e.LevelDisplayName -match "Warn|Avert") { "Yellow" } else { "Gray" }
    Write-Host ("   [{0:HH:mm:ss}] {1}" -f $e.TimeCreated, ($e.Message -split "`n")[0]) -ForegroundColor $color
}

if (-not $MsiPath) { Remove-Item $msi -Force -ErrorAction SilentlyContinue }   # doar MSI-ul descarcat
Write-Host "`nNetGuard Agent este instalat pe $env:COMPUTERNAME. Statia apare in dashboard (Statii) in cateva secunde." -ForegroundColor Green
Write-Host "Jurnalul instalarii: $log"
