# Instalarea serverului NetGuard (Docker + PostgreSQL)

Serverul NetGuard (API + dashboard) rulează într-un container, împreună cu PostgreSQL, pe un calculator din rețeaua
locală. Agenții de pe stațiile Windows se conectează la **IP-ul real** al acestui calculator.

## 1. Pregătirea calculatorului

- **Sistem**: Linux (Ubuntu 22.04+/Debian 12+ recomandat) sau Windows 10/11 cu Docker Desktop (backend WSL 2).
- **Docker**:
  - Linux: [Docker Engine](https://docs.docker.com/engine/install/) – include `docker compose`.
  - Windows: [Docker Desktop](https://docs.docker.com/desktop/setup/install/windows-install/), pornit (iconița din bara de sistem).
- **IP fix**: rezervă adresa în routerul / serverul DHCP (după MAC) sau configurează IP static. Agenții memorează
  adresa serverului; dacă se schimbă, vezi [Schimbarea IP-ului](#schimbarea-ip-ului-serverului).
- **Firewall**: permite intrarea pe TCP **8443** (dashboard) și **5443** (agenți).
  - Linux (ufw): `sudo ufw allow 8443/tcp && sudo ufw allow 5443/tcp`
  - Windows: `setup.ps1` rulat ca administrator creează regulile; manual:
    `New-NetFirewallRule -DisplayName "NetGuard 8443" -Direction Inbound -Protocol TCP -LocalPort 8443 -Action Allow`
    (la fel pentru 5443).
- **Acces la internet** (recomandat): pentru bazele GeoIP, listele de categorii, threat intelligence și VirusTotal.
  Fără internet, pune `GEOIP_ENABLED`, `CATEGORIES_ENABLED`, `THREATINTEL_ENABLED` pe `false` în `.env`.

## 2. Instalare automată

```bash
git clone https://github.com/alex20101992/NetGuard.git
cd NetGuard
./setup.sh                       # sau: ./setup.sh 192.168.1.10
```

```powershell
# Windows: PowerShell ca administrator, Docker Desktop pornit
cd NetGuard
powershell -ExecutionPolicy Bypass -File .\setup.ps1            # sau: -ServerIp 192.168.1.10
```

La final scriptul afișează:
- adresa dashboard-ului: `https://<IP>:8443` (utilizator `admin`, parola din `.env` → `ADMIN_PASSWORD`);
- adresa agenților: `https://<IP>:5443`;
- **amprenta CA** (SHA-256) și **comanda de instalare a agentului** pe stații, gata completată (o singură linie de
  PowerShell – vezi [INSTALL-AGENT.md](INSTALL-AGENT.md)).

Rulat din nou, scriptul păstrează `.env` existent (aceleași parole) și doar reconstruiește / repornește.
`--force` / `-Force` generează un `.env` nou – **doar pentru o instalare nouă** (baza de date existentă păstrează parola
PostgreSQL veche; șterge întâi datele cu `docker compose down -v`).

## 3. Instalare manuală

```bash
cp .env.example .env
nano .env            # SERVER_IP, ADMIN_PASSWORD (min. 12 caractere), ENROLLMENT_TOKEN, POSTGRES_PASSWORD
docker compose up -d --build
docker compose logs -f server      # Ctrl+C pentru ieșire; serverul e gata la „Now listening on…”
```

Generare de valori aleatoare: `openssl rand -base64 30` (Linux) sau
`-join ((48..57)+(65..90)+(97..122) | Get-Random -Count 32 | % {[char]$_})` (PowerShell).

### Variabilele din `.env`

| Variabilă | Descriere |
|---|---|
| `SERVER_IP` | IP-ul calculatorului în rețeaua locală. Intră în certificatul HTTPS și în linkurile din notificări |
| `SERVER_NAME` | Un nume DNS intern opțional (tot în certificat), ex. `netguard.firma.local` |
| `ADMIN_PASSWORD` | Parola contului `admin` creat la **prima** pornire (apoi se schimbă din dashboard) |
| `ENROLLMENT_TOKEN` | Tokenul de înrolare a agenților, folosit la **prima** pornire (apoi se schimbă din *Setări*) |
| `POSTGRES_PASSWORD` | Parola bazei de date (PostgreSQL nu e expus în rețea) |
| `DASHBOARD_PORT` / `AGENT_PORT` | Porturile publicate (implicit 8443 / 5443) |
| `RETENTION_DAYS` | Câte zile se păstrează telemetria (implicit 30) |
| `TZ` | Fusul orar, ex. `Europe/Bucharest` |
| `REQUIRE_AGENT_CERTIFICATE` | `true` = agenții fără certificat de client sunt refuzați (activează după ce toți au fost înrolați) |
| `GEOIP_ENABLED`, `CATEGORIES_ENABLED`, `THREATINTEL_ENABLED` | Descărcările automate (pune `false` fără internet) |

Alte setări ale serverului (praguri de detecție etc.) se dau ca variabile de mediu în `docker-compose.yml`, cu forma
`NetGuard__Sectiune__Cheie` – lista în [FEATURES.md](FEATURES.md#configurare-server-appsettingsjson--netguard).

## 4. Primii pași în dashboard

1. `https://<IP>:8443` → `admin` + parola din `.env`.
2. *Setări*: schimbă parola, activează **MFA**, creează conturi Operator / Viewer pentru colegi.
3. *Setări*: tokenul de înrolare (îl poți regenera oricând – agenții deja înrolați nu sunt afectați).
4. *Integrări → mTLS*: amprenta CA și comanda de instalare a agenților.
5. Opțional: *Verificare linkuri* (cheia VirusTotal), *Integrări* (Telegram, e-mail, SIEM), *Pagina de blocare*
   (organizația, logo, contact), *Politici* și *Grupuri*.

## Certificatul în browser

Serverul își emite singur certificatul HTTPS, semnat de **CA internă NetGuard** (creată la prima pornire, valabilă 10 ani).
Browserele nu o cunosc, deci afișează un avertisment. Variante:

- **Continui** peste avertisment (conexiunea e criptată; doar identitatea nu e verificată de browser).
- **Instalezi CA** pe calculatoarele administratorilor (avertismentul dispare):
  1. Descarcă CA: `https://<IP>:5443/api/agent/ca` (fișierul `netguard-ca.cer`).
  2. Verifică amprenta SHA-256 cu cea din *Integrări → mTLS*.
  3. Windows (ca administrator): `certutil -addstore Root netguard-ca.cer` (sau prin GPO, pentru toți).
     Linux: copiază în `/usr/local/share/ca-certificates/netguard-ca.crt` și rulează `sudo update-ca-certificates`.
- **Certificat propriu** (al organizației sau Let's Encrypt pentru un nume DNS): montează fișierul PFX în container și
  adaugă în `docker-compose.yml`, la `server`:
  ```yaml
      environment:
        Kestrel__Certificates__Default__Path: /certs/netguard.pfx
        Kestrel__Certificates__Default__Password: ${CERT_PASSWORD}
      volumes:
        - ./certs:/certs:ro
  ```
  Agenții rămân legați de CA internă pentru autentificarea lor (mTLS), deci amprenta CA nu se schimbă.

## Schimbarea IP-ului serverului

1. `./setup.sh <IP-nou>` (sau `.\setup.ps1 -ServerIp <IP-nou>`): `.env` e actualizat, containerul repornit, iar
   certificatul HTTPS e reemis automat cu noul IP (CA rămâne aceeași – agenții nu trebuie reînrolați).
2. Pe stații, agentul trebuie să afle adresa nouă. Fie reinstalezi MSI-ul cu `SERVERURL` nou (identitatea agentului se
   păstrează), fie schimbi valoarea `ServerUrl` din `HKLM\SOFTWARE\NetGuard\Agent` (ex. prin GPO → Registry) și repornești
   serviciul `NetGuardAgent`.

Recomandare: dă serverului un **nume DNS intern** (`SERVER_NAME=netguard.firma.local` + o înregistrare în DNS-ul rețelei)
și instalează agenții cu `SERVERURL=https://netguard.firma.local:5443` – la o schimbare de IP actualizezi doar DNS-ul.

## Backup și restaurare

Ce trebuie salvat:
- **baza de date** (volumul `netguard_pgdata`);
- **cheile** (volumul `netguard_keys`): CA internă, cheia de semnare a politicilor, cheile Data Protection.
- fișierul **`.env`**.

```bash
# Backup
docker compose exec -T db pg_dump -U netguard -Fc netguard > netguard-$(date +%F).dump
docker run --rm -v netguard_keys:/k -v "$PWD":/b alpine tar czf /b/netguard-keys-$(date +%F).tgz -C /k .

# Restaurare (pe o instalare nouă, cu același .env)
docker compose up -d db
docker run --rm -v netguard_keys:/k -v "$PWD":/b alpine sh -c "tar xzf /b/netguard-keys-AAAA-LL-ZZ.tgz -C /k && chown -R 1654:1654 /k"
docker compose exec -T db pg_restore -U netguard -d netguard --clean --if-exists < netguard-AAAA-LL-ZZ.dump
docker compose up -d
```

Păstrează backup-urile criptate și în afara serverului: cheile permit semnarea de politici pentru toți agenții.

## Actualizare

```bash
git pull
docker compose up -d --build
```

Schema bazei de date se actualizează automat la pornire (aditiv, fără pierderi de date). Agenții noi se construiesc cu
`scripts\build-agent.ps1` și se distribuie ca MSI (instalarea peste versiunea veche păstrează identitatea).

## Depanare

| Problemă | Ce verifici |
|---|---|
| Dashboard-ul nu se deschide din altă stație | `docker compose ps` (server „healthy”), firewall-ul pe 8443, IP-ul corect |
| `docker compose logs server` arată erori de bază de date | `POSTGRES_PASSWORD` schimbat după prima pornire → refă `.env` vechi sau `docker compose down -v` (șterge datele) |
| Agentul nu se înrolează | Din stație: `Test-NetConnection <IP> -Port 5443`; tokenul și amprenta CA; jurnalul Windows *Application*, sursa *NetGuard* |
| Stațiile apar cu IP-ul `172.x.x.x` (al Docker) | Docker Desktop pe Windows / macOS traduce adresele (NAT). Pe Linux, Docker păstrează IP-ul real al stațiilor |
| Avertisment de certificat | Normal fără CA instalată – vezi [Certificatul în browser](#certificatul-în-browser) |
| Am uitat parola `admin` | Alt cont Admin o poate reseta din *Setări → Utilizatori*. Altfel: `docker compose exec db psql -U netguard -c "DELETE FROM \"Admins\" WHERE \"Username\"='admin'"` și repornește serverul – contul e recreat cu `ADMIN_PASSWORD` din `.env` (doar dacă nu mai există niciun cont) |

## Dezinstalare

```bash
docker compose down        # oprește și șterge containerele (datele rămân în volume)
docker compose down -v     # șterge și datele: baza de date, cheile, cache-urile
```
Pe stații, dezinstalează agentul (vezi [INSTALL-AGENT.md](INSTALL-AGENT.md#dezinstalare)).
