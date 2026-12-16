<#
.SYNOPSIS
  Pornește serverul NetGuard (mod dezvoltare).
  Dashboard: http://localhost:5080   ·   endpoint agenți (mTLS): https://localhost:5443
  Oprire: Ctrl+C în această fereastră.
#>
# Serverul rulează deja (altă fereastră)? Atunci nu pornim un al doilea pe același port.
try {
    $health = Invoke-RestMethod "http://localhost:5080/api/health" -TimeoutSec 3
    if ($health.status -eq "ok") {
        Write-Host "Serverul NetGuard rulează deja pe http://localhost:5080 – deschide adresa în browser." -ForegroundColor Green
        Write-Host "Ca să-l repornești, oprește-l întâi cu Ctrl+C în fereastra în care rulează."
        return
    }
} catch { }

$busy = Get-NetTCPConnection -LocalPort 5080, 5443 -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
if ($busy) {
    $proc = Get-Process -Id $busy.OwningProcess -ErrorAction SilentlyContinue
    Write-Host "Portul $($busy.LocalPort) e ocupat de procesul $($proc.ProcessName) (PID $($busy.OwningProcess))." -ForegroundColor Yellow
    Write-Host "Oprește-l (Stop-Process -Id $($busy.OwningProcess)) și rulează din nou scriptul."
    return
}

$env:ASPNETCORE_ENVIRONMENT = "Development"
Set-Location (Join-Path $PSScriptRoot "..\src\NetGuard.Server")
dotnet run --no-launch-profile
