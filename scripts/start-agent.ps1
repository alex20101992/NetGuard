#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Pornește agentul NetGuard în consolă (pentru test pe acest PC), ca Administrator.
  - Dacă există o versiune mai nouă în publish\agent-next, o copiază întâi în publish\agent.
  - Dacă agentul nu e publicat deloc, îl publică.
  - Token-ul de înrolare e necesar doar la prima pornire (identitatea se salvează în C:\ProgramData\NetGuard).
  Oprire: Ctrl+C. Filtrele WFP aplicate rămân active; curățare completă: .\start-agent.ps1 -Cleanup

.EXAMPLE
  .\scripts\start-agent.ps1 -EnrollmentToken <token din dashboard → Setări>
#>
param(
    [string] $EnrollmentToken = "",
    [switch] $Cleanup
)
$root = Resolve-Path (Join-Path $PSScriptRoot "..")
$dir  = Join-Path $root "publish\agent"
$next = Join-Path $root "publish\agent-next"
$exe  = Join-Path $dir "NetGuard.Agent.exe"

function Get-Ver($p) { if (Test-Path $p) { [version](Get-Item $p).VersionInfo.FileVersion } else { [version]"0.0" } }

if ((Get-Ver (Join-Path $next "NetGuard.Agent.exe")) -gt (Get-Ver $exe)) {
    Write-Host "Actualizez agentul la versiunea $(Get-Ver (Join-Path $next 'NetGuard.Agent.exe'))..."
    New-Item -ItemType Directory -Force $dir | Out-Null
    Copy-Item (Join-Path $next "*") $dir -Force
}
if (-not (Test-Path $exe)) {
    Write-Host "Agentul nu e publicat – îl public acum..."
    dotnet publish (Join-Path $root "src\NetGuard.Agent") -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -o $dir
}

if ($Cleanup) { & $exe --cleanup; return }

Write-Host "NetGuard Agent $(Get-Ver $exe) – oprire cu Ctrl+C" -ForegroundColor Cyan
if ($EnrollmentToken) { & $exe "--NetGuard:EnrollmentToken=$EnrollmentToken" } else { & $exe }
