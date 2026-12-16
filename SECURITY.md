# Securitate

## Raportarea unei vulnerabilități

Nu deschide un *issue* public pentru o vulnerabilitate. Folosește **GitHub → Security → Report a vulnerability**
(raportare privată) sau contactează direct întreținătorul proiectului. Include pașii de reproducere, versiunea serverului
și a agentului și impactul estimat.

## Ce nu se publică niciodată

| Fișier / date | De ce |
|---|---|
| `.env` | Parola `admin` inițială, tokenul de înrolare, parola PostgreSQL |
| Volumul Docker `keys` (`/app/keys`) | CA internă (emite certificatele agenților), **cheia de semnare a politicilor** (cine o are poate trimite politici oricărui agent), cheile Data Protection (decriptează MFA, VirusTotal, notificările) |
| `extension-key/*.pem` | Cheia privată a extensiei (cine o are poate publica actualizări cu același ID) |
| Backup-urile bazei de date | Telemetria stațiilor, utilizatori, secrete criptate |

`.gitignore` exclude aceste fișiere; `scripts/make-github-release.py` verifică în plus copia pregătită pentru GitHub.

## Recomandări pentru producție

- Schimbă parola `admin` la prima autentificare, activează MFA pentru toate conturile, folosește roluri Operator / Viewer.
- Expune serverul **doar în rețeaua locală / VPN**, niciodată direct pe internet.
- După înrolarea stațiilor: `REQUIRE_AGENT_CERTIFICATE=true` (mTLS obligatoriu) și regenerează tokenul de înrolare.
- Fă backup criptat, în afara serverului, pentru volumul `keys`, baza de date și `.env`.
- Semnează MSI-ul agentului cu un certificat de *code signing* al organizației.
- Actualizează regulat imaginea (`git pull && docker compose up -d --build`) și sistemul gazdă.
- Informează utilizatorii despre monitorizare (politică IT, GDPR); NetGuard colectează doar metadate, fără conținutul traficului.
