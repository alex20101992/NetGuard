# 🛡 NetGuard

**Monitorizare, detecție și control al rețelei pentru stațiile Windows dintr-o organizație** – un agent pe fiecare
calculator, un server central (Docker + PostgreSQL) și un dashboard web de administrare.

> *EN: NetGuard is a self-hosted endpoint network monitoring, detection and response platform for Windows workstations:
> a Windows agent (WFP firewall, local DNS filter, process and connection telemetry), an ASP.NET Core server with
> PostgreSQL, a React dashboard and a Chrome/Edge extension for link checking. The documentation is in Romanian.*

```
 Stații Windows (agent)                 Server (Docker)                         Administrator
┌────────────────────────┐   HTTPS    ┌──────────────────────────────┐  HTTPS  ┌───────────────┐
│ NetGuard Agent (MSI)   │   mTLS     │ netguard-server  :5443 agenți│◀───────│ Dashboard web │
│ • conexiuni, DNS,      │──────────▶ │                  :8443 web   │         │ (browser)     │
│   procese, servicii    │ telemetrie │ • detecție, alerte, incidente│         └───────────────┘
│ • firewall WFP         │◀────────── │ • politici semnate (ECDSA)   │──▶ Telegram, e-mail, Teams,
│ • filtru DNS local     │  politici  │ • VirusTotal, threat intel   │    Slack, webhook, SIEM
│ • blocare aplicații    │  semnate   ├──────────────────────────────┤
│ • extensie Chrome/Edge │            │ postgres:17 (rețea internă)  │
└────────────────────────┘            └──────────────────────────────┘
```

## Ce face

- **Vizibilitate**: conexiunile fiecărei stații (cu aplicația, țara, organizația), DNS, procesele pornite, programele
  instalate, manager de activități și servicii Windows live, rețeaua locală (cine cu cine comunică și cât de util e).
- **Detecție**: scanări, brute force, beaconing, exfiltrare, DGA, threat intelligence, VirusTotal (domenii, linkuri,
  fișiere), alerte cu MITRE ATT&CK, corelare în incidente, notificări (Telegram, e-mail, Teams, Slack, webhook, syslog).
- **Control**: blocare IP / port / site / categorii de site-uri / țări / aplicații, pagină de blocare personalizată,
  interzicerea pornirii programelor (CMD, PowerShell…), listă de aplicații permise, execuție interzisă în dosare
  (Descărcări, USB…), izolarea stației.
- **Linkuri și descărcări**: verificarea linkului complet înainte de deschidere (extensia NetGuard + linkuri din programe),
  opțional doar pentru linkurile din e-mail web; descărcările periculoase oprite sau puse în carantină.
- **Securitate**: politici semnate digital, mTLS cu CA internă, roluri (Admin / Operator / Viewer), MFA (TOTP), audit.

Lista completă: [docs/FEATURES.md](docs/FEATURES.md).

## Capturi de ecran

![Privire de ansamblu: stații, conexiuni, alerte, blocări pe categorii, top aplicații, destinații, porturi, țări](docs/screenshots/01-ansamblu.png)

| | |
|---|---|
| **Pagina de blocare** afișată utilizatorului (personalizabilă: organizație, logo, contact) | **Site-uri (DNS)**: ce domenii accesează stațiile, cu aplicația și motivul blocării |
| [![Pagina de blocare](docs/screenshots/02-pagina-de-blocare.png)](docs/screenshots/02-pagina-de-blocare.png) | [![Site-uri DNS](docs/screenshots/06-site-uri-dns.png)](docs/screenshots/06-site-uri-dns.png) |
| **Manager de activități** live: procese, CPU, memorie, acțiuni pe procese | **Procese și terminale**: CMD, PowerShell, scripturi permise / interzise, istoricul pornirilor |
| [![Manager de activități](docs/screenshots/05-manager-de-activitati.png)](docs/screenshots/05-manager-de-activitati.png) | [![Procese și terminale](docs/screenshots/04-procese-si-terminale.png)](docs/screenshots/04-procese-si-terminale.png) |
| **Execuție interzisă în dosare** (Descărcări, USB, Temp…), cu impactul fiecărei reguli | **Categorii de site-uri**: liste publice actualizate zilnic (reclame, malware, phishing, adulți…) |
| [![Execuție interzisă](docs/screenshots/03-executie-interzisa.png)](docs/screenshots/03-executie-interzisa.png) | [![Categorii de site-uri](docs/screenshots/07-categorii-de-site-uri.png)](docs/screenshots/07-categorii-de-site-uri.png) |
| **Grupuri de stații**: regulile se aplică pe grup, pe o stație sau global | |
| [![Grupuri](docs/screenshots/08-grupuri.png)](docs/screenshots/08-grupuri.png) | |

## Cerințe

| Componentă | Cerințe |
|---|---|
| **Server** | Un calculator din rețeaua locală (Linux recomandat, sau Windows cu Docker Desktop), cu IP fix, **Docker** + **Docker Compose v2**, 2 GB RAM, 10 GB disc. Porturile TCP **8443** (dashboard) și **5443** (agenți) accesibile din rețea |
| **Stații** | Windows 10 / 11 sau Windows Server 2016+, x64, drepturi de administrator la instalare |
| **Agentul** | Nimic de construit: MSI-ul gata făcut e în [Releases](https://github.com/alex20101992/NetGuard/releases) (construit automat de GitHub Actions). Doar dacă vrei să-l construiești singur: un PC Windows cu [.NET SDK 10](https://dotnet.microsoft.com/download) |
| **Opțional** | Cheie API [VirusTotal](https://www.virustotal.com/) (verificarea site-urilor, linkurilor, fișierelor), bot Telegram (notificări) |

## Instalare rapidă

### 1. Serverul (Docker + PostgreSQL)

```bash
git clone https://github.com/alex20101992/NetGuard.git
cd NetGuard
./setup.sh                    # Linux / macOS
```

Pe Windows (PowerShell deschis **ca administrator**, cu Docker Desktop pornit):

```powershell
git clone https://github.com/alex20101992/NetGuard.git
cd NetGuard
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

Scriptul de configurare:
1. detectează **IP-ul calculatorului în rețeaua locală** (sau îl dai: `./setup.sh 192.168.1.10`, `.\setup.ps1 -ServerIp 192.168.1.10`);
2. creează `.env` cu parole aleatoare (contul `admin`, tokenul de înrolare a agenților, parola PostgreSQL);
3. construiește imaginea și pornește `netguard-server` + `postgres` (`docker compose up -d --build`);
4. afișează adresa dashboard-ului, **amprenta CA** și **comanda de instalare a agenților**.

> **Important – deschide porturile pe server.** Stațiile se conectează la serverul NetGuard pe **TCP 5443**, iar
> dashboard-ul e pe **TCP 8443**. Pe un server Windows, `setup.ps1` rulat ca administrator le deschide singur; manual
> (PowerShell ca administrator, pe server):
> ```powershell
> New-NetFirewallRule -DisplayName "NetGuard agenti 5443" -Direction Inbound -Protocol TCP -LocalPort 5443 -Action Allow -Profile Domain,Private
> New-NetFirewallRule -DisplayName "NetGuard dashboard 8443" -Direction Inbound -Protocol TCP -LocalPort 8443 -Action Allow -Profile Domain,Private
> ```
> Verificare de pe o stație: `Test-NetConnection <IP-server> -Port 5443` → `TcpTestSucceeded : True`.
> Linux, rețea de tip „Public”, firewall de rețea / antivirus: [docs/INSTALL-SERVER.md](docs/INSTALL-SERVER.md#deschiderea-porturilor-5443-și-8443).

Deschide **`https://<IP-server>:8443`**, autentifică-te cu `admin` și parola din `.env`, apoi:
- schimbă parola și activează MFA (*Setări*);
- opțional: cheia VirusTotal (*Verificare linkuri*), Telegram (*Integrări*), pagina de blocare (*Pagina de blocare*).

> Browserul avertizează la prima deschidere: certificatul HTTPS e emis de CA internă NetGuard. Poți continua sau poți
> instala CA în browser / pe stații – vezi [docs/INSTALL-SERVER.md](docs/INSTALL-SERVER.md#certificatul-în-browser).

Configurare manuală (fără script): `cp .env.example .env`, completează valorile, apoi `docker compose up -d --build`.

### 2. Agentul pe stații

Stațiile **nu au nevoie de .NET** și nici de codul sursă: agentul e publicat gata construit (MSI) în
[Releases](https://github.com/alex20101992/NetGuard/releases), iar un script îl descarcă și îl instalează.

Pe fiecare stație, deschide **PowerShell ca administrator** (Start → scrie „PowerShell” → clic dreapta →
*Run as administrator*) și rulează **o singură comandă**, cu datele serverului tău:

```powershell
[Net.ServicePointManager]::SecurityProtocol='Tls12'; & ([scriptblock]::Create((irm https://github.com/alex20101992/NetGuard/releases/latest/download/install-netguard-agent.ps1))) -ServerUrl https://192.168.1.10:5443 -EnrollmentToken <token> -ServerCaSha256 <amprenta-CA>
```

| Parametru | Ce pui | De unde îl iei |
|---|---|---|
| `-ServerUrl` | `https://<IP-server>:5443` | IP-ul serverului NetGuard |
| `-EnrollmentToken` | tokenul de înrolare | `.env` → `ENROLLMENT_TOKEN` sau dashboard → *Setări* |
| `-ServerCaSha256` | amprenta CA (64 de caractere) | afișată de `setup`, sau dashboard → *Integrări → mTLS* |

> `setup.sh` / `setup.ps1` afișează la final **comanda completă, cu valorile deja puse** – doar o copiezi pe stații.

Scriptul verifică legătura cu serverul și amprenta CA (refuză un server fals), descarcă `NetGuardAgent.msi`, îi verifică
amprenta SHA-256, îl instalează și așteaptă pornirea serviciului. Stația apare în dashboard (*Stații*) în câteva secunde.

Alte variante – stație fără internet (MSI pe stick / partajare), GPO, Intune, verificare fără instalare (`-DryRun`),
dezinstalare (`-Uninstall`): [docs/INSTALL-AGENT.md](docs/INSTALL-AGENT.md).

### 3. Extensia pentru Chrome / Edge (opțional)

Verifică fiecare link înainte de deschidere (inclusiv în Gmail / Outlook web) și oprește descărcările periculoase.
Instalare, cheie proprie și publicare: [docs/EXTENSION.md](docs/EXTENSION.md).

## Operare

| Acțiune | Comandă (în dosarul proiectului) |
|---|---|
| Stare / jurnal | `docker compose ps` · `docker compose logs -f server` |
| Oprire / pornire | `docker compose stop` · `docker compose start` |
| Actualizare server | `git pull` apoi `docker compose up -d --build` |
| Actualizare agent pe o stație | aceeași comandă de instalare (ia ultima versiune din Releases; datele de conectare se păstrează) |
| Backup bază de date | `docker compose exec -T db pg_dump -U netguard netguard > netguard.sql` |
| Backup chei (CA, semnare politici) | `docker run --rm -v netguard_keys:/k -v "$PWD":/b alpine tar czf /b/netguard-keys.tgz -C /k .` |
| Schimbarea IP-ului serverului | `./setup.sh <IP-nou>` (sau `.\setup.ps1 -ServerIp <IP-nou>`), apoi agenții – vezi INSTALL-SERVER |
| Ștergere completă (inclusiv datele!) | `docker compose down -v` |

**Fă backup la volumul `keys`**: conține CA internă, cheia de semnare a politicilor și cheile care criptează secretele
(MFA, VirusTotal, notificări). Fără ele, agenții trebuie reînrolați și secretele reintroduse.

## Porturi

| Port | Cine îl folosește |
|---|---|
| **8443/TCP** | Dashboard-ul (browserul administratorilor). Deschis în firewall-ul serverului |
| **5443/TCP** | Agenții (HTTPS cu certificat de client) – înrolare, telemetrie, politici. **Trebuie deschis în firewall-ul serverului** |
| 5432/TCP | PostgreSQL – **doar** în rețeaua internă Docker, nu e publicat |

Pe stații, agentul ascultă doar local: 127.78.71.1:80/443 (pagina de blocare), 127.0.0.1:53 (filtrul DNS),
127.0.0.1:48653 (extensia de browser).

## Structura proiectului

```
src/NetGuard.Server/     API + dashboard (ASP.NET Core 10, EF Core, PostgreSQL / SQLite, SignalR)
src/NetGuard.Agent/      agentul Windows (serviciu, WFP, ETW, filtru DNS, pagina de blocare)
src/NetGuard.Shared/     contractele agent ↔ server, validarea regulilor, semnarea politicilor
dashboard/               interfața web (React 19 + TypeScript + Vite)
extension/               extensia Chrome / Edge (Manifest V3)
installer/               installer-ul MSI al agentului (WiX 5)
scripts/                 build-agent, install-agent, pack-extension, make-github-release …
docs/                    documentație: funcționalități, instalare server / agent / extensie
Dockerfile, docker-compose.yml, .env.example, setup.sh, setup.ps1
```

Dezvoltare locală (fără Docker): `.\scripts\start-server.ps1` (SQLite, http://localhost:5080) și
`.\scripts\start-agent.ps1` – vezi [docs/FEATURES.md](docs/FEATURES.md#pornire-rapidă-dezvoltare).

## Securitate și aspecte juridice

- Nu publica niciodată: `.env`, volumul `keys`, `extension-key/*.pem`. Vulnerabilități: [SECURITY.md](SECURITY.md).
- NetGuard colectează **metadate** de rețea și de procese (fără conținutul traficului). Înainte de folosire într-o
  organizație: informarea angajaților, politica IT internă și, unde e cazul, o evaluare de impact (GDPR / DPIA).
- Contul gratuit VirusTotal e destinat uzului necomercial; pentru o organizație e nevoie de o licență VirusTotal.
- Bazele GeoIP (DB-IP Lite) și listele de categorii / threat intelligence sunt descărcate la rulare de la sursele lor,
  fiecare cu licența proprie.

## Licență

Copyright (C) 2026 Contributorii NetGuard

NetGuard este software liber, distribuit sub **GNU General Public License v3.0** ([LICENSE](LICENSE)): îl poți folosi,
studia, modifica și redistribui. Dacă distribui o versiune modificată (sau binare construite din ea – ex. MSI-ul agentului,
imaginea Docker), trebuie să o distribui tot sub GPL-3.0, împreună cu codul sursă. Programul este oferit **fără nicio
garanție**.
