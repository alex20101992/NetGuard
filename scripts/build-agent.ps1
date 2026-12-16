<#
.SYNOPSIS
  Construiește agentul NetGuard pentru Windows: executabilul (publish\agent) și installer-ul MSI (publish\NetGuardAgent.msi).

.DESCRIPTION
  Necesită .NET SDK 10 (https://dotnet.microsoft.com/download). MSI-ul folosește WiX Toolset v5, descărcat automat
  ca pachet NuGet la prima construire (nu trebuie instalat separat).

.EXAMPLE
  .\scripts\build-agent.ps1            # exe + MSI
  .\scripts\build-agent.ps1 -NoMsi     # doar exe (pentru scripts\install-agent.ps1)
#>
param([switch] $NoMsi)
$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..")
$out = Join-Path $root "publish"

if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) { throw "Instalează .NET SDK 10: https://dotnet.microsoft.com/download" }

Write-Host "Publicare agent (self-contained, un singur exe)..."
dotnet publish (Join-Path $root "src\NetGuard.Agent\NetGuard.Agent.csproj") -c Release -r win-x64 --self-contained `
    -p:PublishSingleFile=true -o (Join-Path $out "agent")
if ($LASTEXITCODE -ne 0) { throw "Publicarea agentului a eșuat." }
Write-Host "Agent: $(Join-Path $out 'agent\NetGuard.Agent.exe')" -ForegroundColor Green

if (-not $NoMsi) {
    Write-Host "Construiesc installer-ul MSI..."
    dotnet build (Join-Path $root "installer\NetGuard.Agent.Installer") -c Release
    if ($LASTEXITCODE -ne 0) { throw "Construirea MSI a eșuat." }
    $msi = Get-ChildItem (Join-Path $root "installer\NetGuard.Agent.Installer\bin") -Recurse -Filter NetGuardAgent.msi |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    Copy-Item $msi.FullName (Join-Path $out "NetGuardAgent.msi") -Force
    Write-Host "MSI:   $(Join-Path $out 'NetGuardAgent.msi')" -ForegroundColor Green
}

Write-Host ""
Write-Host "Instalare pe o stație (ca administrator), cu datele afișate de setup / din dashboard (Integrări -> mTLS):"
Write-Host "  msiexec /i NetGuardAgent.msi /qn SERVERURL=https://<IP-SERVER>:5443 ENROLLMENTTOKEN=<token> SERVERCASHA256=<amprenta CA>"
