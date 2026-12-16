#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Dezinstalează NetGuard Agent și elimină TOATE efectele lui asupra stației:
  serviciul, filtrele WFP, regulile din Windows Firewall, secțiunea din hosts, regula NRPT a filtrului DNS
  și politicile de browser. Pentru instalările făcute cu MSI, folosește „Aplicații și caracteristici” sau msiexec /x.
#>
param(
    [string] $InstallDir = "$env:ProgramFiles\NetGuard\Agent",
    [switch] $KeepData
)

$ErrorActionPreference = "Continue"
$ServiceName = "NetGuardAgent"

if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
    Stop-Service $ServiceName -Force
    Write-Host "Serviciul a fost oprit."
}

# Curățarea completă o face agentul însuși (filtre WFP persistente, firewall, hosts, NRPT, politici browser).
# Rulează ca SYSTEM: filtrele WFP create de serviciu sunt protejate împotriva ștergerii de către administratori.
$exe = Join-Path $InstallDir "NetGuard.Agent.exe"
if (Test-Path $exe) {
    $log = Join-Path $env:TEMP "netguard-cleanup.log"
    $task = "NetGuardCleanup"
    $action = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c `"`"$exe`" --cleanup > `"$log`" 2>&1`""
    Register-ScheduledTask -TaskName $task -Action $action -User "SYSTEM" -RunLevel Highest -Force | Out-Null
    Start-ScheduledTask -TaskName $task
    $deadline = (Get-Date).AddSeconds(60)
    do { Start-Sleep 1 } while ((Get-ScheduledTask -TaskName $task).State -eq "Running" -and (Get-Date) -lt $deadline)
    Unregister-ScheduledTask -TaskName $task -Confirm:$false
    if (Test-Path $log) { Get-Content $log | ForEach-Object { Write-Host "  $_" }; Remove-Item $log }
}

if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
    sc.exe delete $ServiceName | Out-Null
    Write-Host "Serviciul a fost șters."
}

# Plasă de siguranță pentru versiuni mai vechi ale agentului (fără --cleanup)
# Reguli firewall
$rules = Get-NetFirewallRule -Group "NetGuard" -ErrorAction SilentlyContinue
if ($rules) {
    $rules | Remove-NetFirewallRule
    Write-Host "Șterse $($rules.Count) reguli de firewall NetGuard."
}

# Secțiunea din hosts
$hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
$content = Get-Content $hosts -Raw
$clean = [regex]::Replace($content, "(\r?\n)*# >>> NetGuard BEGIN.*?# <<< NetGuard END\r?\n?", "`r`n", "Singleline")
if ($clean -ne $content) {
    Set-Content $hosts $clean.TrimEnd() -Encoding utf8
    ipconfig /flushdns | Out-Null
    Write-Host "Secțiunea NetGuard a fost eliminată din hosts."
}

# Politicile de browser setate de NetGuard (doar valorile noastre; alte politici rămân neatinse)
foreach ($k in "HKLM:\SOFTWARE\Policies\Google\Chrome", "HKLM:\SOFTWARE\Policies\Microsoft\Edge") {
    if (Test-Path $k) { Remove-ItemProperty $k -Name DnsOverHttpsMode, BuiltInDnsClientEnabled -ErrorAction SilentlyContinue }
}
Remove-Item "HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS" -Recurse -ErrorAction SilentlyContinue
foreach ($k in "HKLM:\SOFTWARE\Policies\Google\Chrome", "HKLM:\SOFTWARE\Policies\Google",
               "HKLM:\SOFTWARE\Policies\Mozilla\Firefox", "HKLM:\SOFTWARE\Policies\Mozilla") {
    $item = Get-Item $k -ErrorAction SilentlyContinue
    if ($item -and $item.ValueCount -eq 0 -and $item.SubKeyCount -eq 0) { Remove-Item $k }
}
Write-Host "Politicile DoH pentru browsere au fost eliminate."

if (Test-Path $InstallDir) { Remove-Item $InstallDir -Recurse -Force }
if (-not $KeepData) { Remove-Item "$env:ProgramData\NetGuard" -Recurse -Force -ErrorAction SilentlyContinue }

Write-Host "NetGuard Agent a fost dezinstalat." -ForegroundColor Green
