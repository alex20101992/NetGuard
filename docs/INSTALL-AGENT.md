# Instalarea agentului NetGuard pe stațiile Windows

Agentul rulează ca serviciu Windows (`NetGuardAgent`, cont LocalSystem, pornire automată, repornire la eșec). Trimite
serverului telemetria și aplică politicile primite (firewall WFP, filtru DNS local, blocarea aplicațiilor etc.).

**Cerințe pe stație**: Windows 10 / 11 sau Windows Server 2016+, x64, un cont de administrator, acces la serverul NetGuard
pe TCP 5443. **Nu e nevoie de .NET, Visual Studio sau de codul sursă**: agentul e „self-contained” (un singur exe, cu tot
ce îi trebuie), împachetat într-un installer MSI publicat în
[GitHub Releases](https://github.com/alex20101992/NetGuard/releases).

## 1. Datele de conectare

Le afișează `setup.sh` / `setup.ps1` la finalul instalării serverului (cu tot cu comanda gata completată), sau le găsești
în dashboard:

| Parametru | Valoare | De unde |
|---|---|---|
| Adresa serverului | `https://<IP-server>:5443` | IP-ul calculatorului pe care rulează serverul |
| Tokenul de înrolare | un șir lung | `.env` → `ENROLLMENT_TOKEN`, sau dashboard → *Setări → Token de înrolare* |
| Amprenta CA | 64 de caractere (0-9, A-F) | dashboard → *Integrări → mTLS* |

Amprenta CA face ca agentul să accepte **doar** serverul tău – un server fals din rețea e refuzat.

> **Înainte de instalare: portul 5443 trebuie să fie deschis pe server.** Agentul comunică cu serverul NetGuard pe
> **TCP 5443**; dacă portul e blocat în firewall-ul calculatorului-server (sau al rețelei), instalarea se oprește cu
> „Serverul nu raspunde pe <IP>:5443”. Verifică de pe stație, în PowerShell:
> ```powershell
> Test-NetConnection <IP-server> -Port 5443
> ```
> Trebuie să apară `TcpTestSucceeded : True`. Dacă e `False`, deschide portul pe server (PowerShell ca administrator):
> ```powershell
> New-NetFirewallRule -DisplayName "NetGuard agenti 5443" -Direction Inbound -Protocol TCP -LocalPort 5443 -Action Allow -Profile Domain,Private
> ```
> Detalii (rețea „Public”, Linux, firewall de rețea, antivirus):
> [INSTALL-SERVER.md – Deschiderea porturilor](INSTALL-SERVER.md#deschiderea-porturilor-5443-și-8443).

## 2. Instalare pe o stație – o singură comandă (recomandat)

1. Pe stație: **Start** → scrie `PowerShell` → clic dreapta pe *Windows PowerShell* → **Run as administrator**.
2. Lipește comanda (cu datele tale) și apasă Enter:

```powershell
[Net.ServicePointManager]::SecurityProtocol='Tls12'; & ([scriptblock]::Create((irm https://github.com/alex20101992/NetGuard/releases/latest/download/install-netguard-agent.ps1))) -ServerUrl https://192.168.1.10:5443 -EnrollmentToken <token> -ServerCaSha256 <amprenta-CA>
```

Ce face scriptul [`install-netguard-agent.ps1`](../scripts/install-netguard-agent.ps1), pas cu pas:

| Pas | Detalii |
|---|---|
| Verifică stația | drepturi de administrator, Windows pe 64 de biți |
| Verifică datele | adresa (adaugă singur `https://` și portul 5443 dacă lipsesc), tokenul, amprenta (acceptă și forma `AA:BB:…`) |
| Verifică serverul | portul e accesibil; **amprenta CA a serverului = cea dată** (altfel se oprește) |
| Descarcă agentul | `NetGuardAgent.msi` din ultimul Release, apoi îi verifică amprenta SHA-256 (fișierul `.sha256` din Release) |
| Instalează | `msiexec` silențios cu datele de conectare (tokenul nu apare în jurnal), jurnal în `%TEMP%\NetGuardInstall` |
| Confirmă | așteaptă pornirea serviciului `NetGuardAgent` și afișează mesajele agentului (înrolare, erori) |

Opțiuni utile (se adaugă la sfârșitul comenzii):

| Opțiune | Efect |
|---|---|
| `-DryRun` | face toate verificările (server, amprentă, descărcare), **fără să instaleze** – bun pentru un test înainte |
| `-Version 0.11.1` | instalează o anumită versiune, nu ultima |
| `-MsiPath C:\Kit\NetGuardAgent.msi` | folosește un MSI local, nu îl descarcă |
| `-MsiUrl http://server/NetGuardAgent.msi` | descarcă MSI-ul din altă parte (ex. o partajare web internă) |
| `-Status` | arată agentul deja instalat: versiunea, serviciul, serverul și amprenta CA pentru care e configurat, identitatea |
| `-Uninstall` | dezinstalează complet agentul (inclusiv identitatea stației); cu `-KeepData` păstrează datele |

> Descărcarea de pe GitHub funcționează doar dacă depozitul e **public**. Pentru un depozit privat sau stații fără
> internet, folosește varianta 3.

### Instalare la distanță, din PowerShell (mai multe stații)

Din calculatorul administratorului, pe stațiile cu PowerShell Remoting (WinRM) activ în domeniu:

```powershell
$stații = "PC-01", "PC-02", "PC-03"
Invoke-Command -ComputerName $stații -ScriptBlock {
    [Net.ServicePointManager]::SecurityProtocol = 'Tls12'
    & ([scriptblock]::Create((irm https://github.com/alex20101992/NetGuard/releases/latest/download/install-netguard-agent.ps1))) `
        -ServerUrl https://192.168.1.10:5443 -EnrollmentToken <token> -ServerCaSha256 <amprenta-CA>
}
```

### Stația are deja un agent (de exemplu, configurat pentru alt server)

**Cum vezi ce e instalat** (PowerShell ca administrator pe stație):

```powershell
& ([scriptblock]::Create((irm https://github.com/alex20101992/NetGuard/releases/latest/download/install-netguard-agent.ps1))) -Status
```

Rezultat (exemplu):
```
>> Agentul NetGuard pe PC-BIROU-01
   Instalat prin:   MSI
   Versiune:        0.11.1
   Serviciu:        Running
   Server:          https://192.168.5.20:5443
   Amprenta CA:     7A3F…E91C
   Identitate:      da, ID agent 3f2c…  (C:\ProgramData\NetGuard)
```

Compară **Amprenta CA** cu cea a serverului tău (dashboard → *Integrări → mTLS*). Fără script, aceleași informații:

```powershell
Get-Service NetGuardAgent
Get-ItemProperty HKLM:\SOFTWARE\NetGuard\Agent | Select-Object ServerUrl, ServerCaSha256
Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\* | Where-Object DisplayName -eq "NetGuard Agent" | Select-Object DisplayVersion, PSChildName
```

**Ce face comanda de instalare când găsește un agent existent** – nu trebuie să-l elimini manual:

| Situație | Ce face scriptul |
|---|---|
| Agent configurat pentru **alt server** (altă amprentă CA) sau cu configurație necunoscută | îl **elimină complet** (MSI, serviciu, filtre, filtru DNS, **identitatea veche** din `%ProgramData%\NetGuard`), apoi instalează agentul nou, care se înrolează la serverul tău |
| Același server, adresă nouă (ex. serverul și-a schimbat IP-ul) | actualizează adresa; identitatea și certificatul stației se păstrează |
| Același server, instalat fără MSI (cu `install-agent.ps1`) | înlocuiește instalarea cu MSI-ul, păstrând identitatea |
| Același server și aceeași adresă | actualizează / reinstalează agentul |

De ce contează identitatea: agentul înrolat la un server **reține CA-ul acelui server** (protecție anti-MITM). Un agent
reinstalat peste identitatea veche ar refuza serverul nou – de aceea, la schimbarea serverului, identitatea e ștearsă.
Carantina (`%ProgramData%\NetGuard\quarantine`) nu e ștearsă. Cu `-DryRun` vezi ce s-ar face, fără să se schimbe nimic.

**Eliminare manuală** (fără script), PowerShell ca administrator:
```powershell
$app = Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\* | Where-Object DisplayName -eq "NetGuard Agent"
if ($app) { Start-Process msiexec.exe -ArgumentList "/x", $app.PSChildName, "/qn" -Wait }
Get-ChildItem "$env:ProgramData\NetGuard" -Force -ErrorAction SilentlyContinue | Where-Object Name -ne "quarantine" | Remove-Item -Recurse -Force
```
În dashboard-ul serverului vechi, stația se poate apoi **revoca** (*Stații → stația → Revocă*).

## 3. Stație fără internet (MSI pe stick sau partajare)

1. De pe un calculator cu internet, descarcă din [Releases](https://github.com/alex20101992/NetGuard/releases) fișierele
   `NetGuardAgent.msi`, `NetGuardAgent.msi.sha256` și `install-netguard-agent.ps1`.
2. Copiază-le pe stație (sau pe o partajare din rețea).
3. Pe stație, PowerShell ca administrator, în dosarul cu fișierele:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\install-netguard-agent.ps1 -MsiPath .\NetGuardAgent.msi -ServerUrl https://192.168.1.10:5443 -EnrollmentToken <token> -ServerCaSha256 <amprenta-CA>
   ```
   sau direct cu `msiexec` (cmd ca administrator):
   ```bat
   msiexec /i NetGuardAgent.msi /qn SERVERURL=https://192.168.1.10:5443 ENROLLMENTTOKEN=<token> SERVERCASHA256=<amprenta-CA>
   ```

## 4. Multe stații: GPO sau Intune

**GPO (Active Directory)**
1. Pune `NetGuardAgent.msi` pe o partajare citibilă de calculatoare: `\\server\share\NetGuardAgent.msi`.
2. *Computer Configuration → Policies → Windows Settings → Scripts → Startup*, un script `.bat`:
   ```bat
   msiexec /i \\server\share\NetGuardAgent.msi /qn SERVERURL=https://192.168.1.10:5443 ENROLLMENTTOKEN=<token> SERVERCASHA256=<amprenta-CA>
   ```
3. Stațiile instalează agentul la următoarea repornire (o instalare existentă e doar actualizată).

**Intune / alt MDM**: aplicație *Line-of-business* (MSI), argumente:
`/qn SERVERURL=https://<IP>:5443 ENROLLMENTTOKEN=<token> SERVERCASHA256=<amprenta-CA>`.

## 5. Verificare

- Dashboard → *Stații*: stația apare în câteva secunde, online, cu versiunea agentului.
- Pe stație: `Get-Service NetGuardAgent` → *Running*.
- Mesajele agentului: *Event Viewer → Windows Logs → Application*, sursa **NetGuard**.

| Problemă | Ce verifici |
|---|---|
| „Serverul nu răspunde” | **Portul 5443 nu e deschis** în firewall-ul serverului (cel mai des) – vezi caseta de la punctul 1; apoi IP-ul serverului și că rulează (`docker compose ps`). Din stație: `Test-NetConnection <IP-server> -Port 5443` |
| „Amprenta CA NU corespunde” | Amprenta copiată greșit, serverul a fost reinstalat (CA nouă) sau adresa e a altui server |
| „Descărcarea a eșuat” | Stația are internet? Depozitul e public și are un Release? Altfel varianta 3 (`-MsiPath`) |
| `irm : … Соединение было неожиданно закрыто` / *The underlying connection was closed* / *Conexiunea a fost închisă* | Depozitul GitHub e **privat** sau Release-ul nu există încă (GitHub răspunde „Not Found”, iar Windows PowerShell 5.1 îl afișează așa). Fă depozitul public (*Settings → Change visibility*) sau verifică în *Actions* că Release-ul a fost creat; altfel varianta 3 |
| „Ruleaza PowerShell CA ADMINISTRATOR” | Deschide PowerShell cu *Run as administrator* |
| „irm nu e recunoscut” / eroare TLS | Windows foarte vechi: copiază fișierele și folosește varianta 3 |
| Stația nu apare în dashboard, serviciul rulează | Tokenul a fost regenerat între timp → reinstalează cu tokenul curent; vezi Event Viewer (sursa NetGuard) |
| Execuția scripturilor e blocată | Comanda cu `irm` nu e afectată; pentru fișier folosește `powershell -ExecutionPolicy Bypass -File …` |

## 6. După înrolarea tuturor stațiilor

- În `.env` pe server: `REQUIRE_AGENT_CERTIFICATE=true`, apoi `docker compose up -d` – serverul acceptă doar agenții cu
  certificatul emis de CA internă (mTLS complet).
- Poți regenera tokenul de înrolare (*Setări*): agenții deja înrolați nu sunt afectați.

## Actualizarea agentului

Rulează din nou aceeași comandă de instalare: ia ultima versiune din Releases și o instalează peste cea veche. Datele de
conectare, identitatea și certificatul stației se păstrează. (Cu `msiexec /i` parametrii pot lipsi la actualizare.)

## Dezinstalare

```powershell
& ([scriptblock]::Create((irm https://github.com/alex20101992/NetGuard/releases/latest/download/install-netguard-agent.ps1))) -Uninstall
```
Elimină complet agentul, inclusiv identitatea stației din `%ProgramData%\NetGuard` (carantina rămâne); cu `-KeepData`
datele rămân. Alternativ: `msiexec /x NetGuardAgent.msi /qn` sau *Setări Windows → Aplicații → NetGuard Agent →
Dezinstalare* – acestea **nu** șterg identitatea (`%ProgramData%\NetGuard`); șterge-o manual dacă stația va fi înrolată la
alt server.
Dezinstalarea oprește serviciul și elimină tot ce a configurat agentul (filtre WFP, filtrul DNS, regulile de blocare a
programelor, politicile de browser). În dashboard, stația se poate apoi **revoca** (*Stații → stația → Revocă*).

## Ce modifică agentul pe stație

- Filtre în Windows Filtering Platform (blocări, izolare) – persistente, recreate dacă sunt șterse.
- Un resolver DNS local pe 127.0.0.1:53 (filtrul de site-uri) și o regulă NRPT.
- Pagina de blocare pe 127.78.71.1 (porturile 80 / 443), cu un CA local adăugat în rădăcinile de încredere.
- Politici Chrome / Edge / Firefox: DNS-over-HTTPS oprit (ca filtrul DNS să funcționeze), configurarea extensiei NetGuard.
- Opțional, la cererea administratorului: *Image File Execution Options* (programe interzise), Software Restriction
  Policies (execuție interzisă în dosare), carantina descărcărilor periculoase (`%ProgramData%\NetGuard\quarantine`).

Datele agentului: `%ProgramData%\NetGuard` (acces doar SYSTEM și Administrators).

---

## Pentru întreținătorul proiectului: publicarea unei versiuni noi a agentului

MSI-ul din Releases e construit automat de GitHub Actions ([`.github/workflows/release-agent.yml`](../.github/workflows/release-agent.yml))
pe o mașină Windows a GitHub – nu e nevoie de nimic instalat local.

1. Actualizează versiunea în `src/NetGuard.Agent/NetGuard.Agent.csproj` (`<Version>`), fă commit și push.
2. Creează un tag cu aceeași versiune și trimite-l:
   ```bash
   git tag v0.11.1
   git push origin v0.11.1
   ```
   (sau: GitHub → *Actions* → *Release agent* → *Run workflow*, cu versiunea).
3. În ~5 minute apare Release-ul `v0.11.1` cu `NetGuardAgent.msi`, `NetGuardAgent.msi.sha256`,
   `NetGuard.Agent-win-x64.zip` și `install-netguard-agent.ps1`. Comanda de instalare ia automat ultima versiune.

Construire locală (opțional, pe un PC cu [.NET SDK 10](https://dotnet.microsoft.com/download)):
`.\scripts\build-agent.ps1` → `publish\NetGuardAgent.msi`.

Recomandat în producție: semnează MSI-ul cu un certificat de *code signing* al organizației
(`signtool sign /fd SHA256 /a /tr http://timestamp.digicert.com /td SHA256 NetGuardAgent.msi`); nesemnat,
SmartScreen sau antivirusul pot avertiza. Scriptul de instalare afișează semnătura când există.
