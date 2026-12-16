# Instalarea agentului NetGuard pe stațiile Windows

Agentul rulează ca serviciu Windows (`NetGuardAgent`, cont LocalSystem, pornire automată, repornire la eșec). Trimite
serverului telemetria și aplică politicile primite (firewall WFP, filtru DNS local, blocarea aplicațiilor etc.).

**Cerințe**: Windows 10 / 11 sau Windows Server 2016+, x64. Stația trebuie să ajungă la serverul NetGuard pe TCP 5443.

## 1. Construirea installer-ului (o singură dată)

Pe un PC Windows cu [.NET SDK 10](https://dotnet.microsoft.com/download):

```powershell
cd NetGuard
.\scripts\build-agent.ps1
```

Rezultat:
- `publish\NetGuardAgent.msi` – installer-ul pentru stații (WiX 5 se descarcă automat la prima construire);
- `publish\agent\NetGuard.Agent.exe` – agentul (pentru instalarea cu script, fără MSI).

> Recomandat în producție: semnează MSI-ul și exe-ul cu certificatul de *code signing* al organizației
> (`signtool sign /fd SHA256 /a /tr http://timestamp.digicert.com /td SHA256 publish\NetGuardAgent.msi`).
> Nesemnate, SmartScreen sau antivirusul pot avertiza.

## 2. Datele necesare

| Parametru MSI | De unde îl iei |
|---|---|
| `SERVERURL` | `https://<IP-server>:5443` (afișat de `setup.sh` / `setup.ps1`) |
| `ENROLLMENTTOKEN` | `.env` → `ENROLLMENT_TOKEN`, sau dashboard → *Setări → Token de înrolare* |
| `SERVERCASHA256` | Amprenta CA afișată de setup, sau dashboard → *Integrări → mTLS* |

Amprenta CA face ca agentul să accepte **doar** serverul tău (protecție împotriva unui server fals în rețea).

## 3. Instalare

### O stație (manual)

Copiază `NetGuardAgent.msi` pe stație și rulează în **cmd / PowerShell ca administrator**:

```powershell
msiexec /i NetGuardAgent.msi /qn SERVERURL=https://192.168.1.10:5443 ENROLLMENTTOKEN=<token> SERVERCASHA256=<amprenta>
```

Cu jurnal de instalare (pentru depanare): adaugă `/l*v C:\Windows\Temp\netguard-install.log`.

### Multe stații: GPO (Active Directory)

1. Pune MSI-ul pe o partajare citibilă de calculatoare: `\\server\share\NetGuardAgent.msi`.
2. Creează un fișier de transformare (`.mst`) cu proprietățile de mai sus (ex. cu Orca) **sau** folosește un script de
   pornire (*Computer Configuration → Policies → Windows Settings → Scripts → Startup*):
   ```bat
   msiexec /i \\server\share\NetGuardAgent.msi /qn SERVERURL=https://192.168.1.10:5443 ENROLLMENTTOKEN=<token> SERVERCASHA256=<amprenta>
   ```
3. Stațiile instalează agentul la următoarea repornire.

### Multe stații: Intune / alt MDM

Aplicație *Line-of-business* (MSI) cu argumentele de linie de comandă:
`/qn SERVERURL=https://<IP>:5443 ENROLLMENTTOKEN=<token> SERVERCASHA256=<amprenta>`.

### Fără MSI (script)

```powershell
# PowerShell ca administrator, din dosarul proiectului (după build-agent.ps1 -NoMsi)
.\scripts\install-agent.ps1 -ServerUrl https://192.168.1.10:5443 -EnrollmentToken <token> -ServerCaSha256 <amprenta>
```

## 4. Verificare

- În dashboard, *Stații*: stația apare în câteva secunde, online, cu versiunea agentului.
- Pe stație: `Get-Service NetGuardAgent` → *Running*.
- Probleme: *Event Viewer → Windows Logs → Application*, sursa **NetGuard**.

| Problemă | Ce verifici |
|---|---|
| Stația nu apare | `Test-NetConnection <IP-server> -Port 5443`; firewall-ul serverului; `SERVERURL` cu `https://` și portul 5443 |
| „Amprenta CA nu corespunde” | `SERVERCASHA256` copiat greșit sau serverul a fost reinstalat (CA nouă) |
| „Token invalid” | Tokenul a fost regenerat în dashboard: folosește-l pe cel curent |
| Agentul a fost înrolat, apoi serverul reinstalat de la zero | Reinstalează agentul cu datele noi (identitatea veche nu mai e validă) |

## 5. După înrolarea tuturor stațiilor

- În `.env`: `REQUIRE_AGENT_CERTIFICATE=true`, apoi `docker compose up -d` – serverul acceptă doar agenți cu certificatul
  emis de CA internă (mTLS complet).
- Poți regenera tokenul de înrolare (*Setări*): agenții înrolați nu sunt afectați.

## Actualizarea agentului

Construiește MSI-ul nou (`build-agent.ps1`) și instalează-l peste cel vechi (aceeași comandă `msiexec /i`, parametrii pot
lipsi – sunt păstrați de la instalarea anterioară). Identitatea și certificatul stației se păstrează.

## Dezinstalare

```powershell
msiexec /x NetGuardAgent.msi /qn
```
Dezinstalarea oprește serviciul și elimină tot ce a configurat agentul (filtre WFP, filtrul DNS, regulile de blocare a
programelor, politicile de browser). Fără MSI: `.\scripts\uninstall-agent.ps1`. În dashboard, stația se poate apoi
**revoca** (*Stații → stația → Revocă*).

## Ce modifică agentul pe stație

- Filtre în Windows Filtering Platform (blocări, izolare) – persistente, recreate dacă sunt șterse.
- Un resolver DNS local pe 127.0.0.1:53 (filtrul de site-uri) și o regulă NRPT.
- Pagina de blocare pe 127.78.71.1 (porturile 80 / 443), cu un CA local adăugat în rădăcinile de încredere.
- Politici Chrome / Edge / Firefox: DNS-over-HTTPS oprit (ca filtrul DNS să funcționeze), configurarea extensiei NetGuard.
- Opțional, la cererea administratorului: *Image File Execution Options* (programe interzise), Software Restriction
  Policies (execuție interzisă în dosare), carantina descărcărilor periculoase (`%ProgramData%\NetGuard\quarantine`).

Datele agentului: `%ProgramData%\NetGuard` (acces doar SYSTEM și Administrators).
