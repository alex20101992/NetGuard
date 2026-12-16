# NetGuard – documentația funcționalităților

> Instalarea pe server (Docker + PostgreSQL) și pe stații: [README](../README.md), [INSTALL-SERVER](INSTALL-SERVER.md), [INSTALL-AGENT](INSTALL-AGENT.md), [EXTENSION](EXTENSION.md).

Sistem de monitorizare, detecție și control al traficului de rețea pentru stații Windows:
un **agent** instalat pe fiecare calculator, un **server** central și un **dashboard** de administrare.

```
Stație Windows                         Server central                          Admin
┌───────────────────────┐   mTLS    ┌─────────────────────────────┐  HTTPS   ┌──────────────┐
│ NetGuard.Agent (MSI)  │──────────▶│ NetGuard.Server             │◀────────│ Dashboard    │
│ serviciu LocalSystem  │ telemetrie│ ASP.NET Core                │ SignalR │ React + TS   │
│ • ETW rețea + DNS     │◀──────────│ SQLite / PostgreSQL         │  live   │ roluri + MFA │
│ • polling IP Helper   │ politici  │ • detecție + threat intel   │         └──────────────┘
│ • filtre WFP          │ SEMNATE   │ • GeoIP, categorii site-uri │
│ • filtru DNS local    │           │ • CA internă (mTLS)         │──▶ e-mail, Teams, Slack,
│ • coadă offline       │           │ • alerte, audit, retenție   │    webhook, SIEM (syslog CEF)
└───────────────────────┘           └─────────────────────────────┘
```

## Funcționalități

### Vizibilitate (agent)
| Funcție | Detalii |
|---|---|
| **Fiecare conexiune** | TCP și UDP, de ieșire și de intrare, cu aplicația (nume, cale, PID), IP-urile, porturile și starea |
| **Captură completă prin ETW** | `Microsoft-Windows-Kernel-Network` prinde și conexiunile de sub o secundă, dă direcția exactă (conectare vs. acceptare), vede destinațiile UDP și numără **octeții trimiși și primiți** pe fiecare conexiune |
| **Polling IP Helper** | Reconciliază conexiunile existente la pornire și evenimentele ETW pierdute. E singura sursă când agentul nu are drepturi de admin |
| **Site-uri accesate** | Interogările DNS (ETW `DNS-Client`), cu aplicația. Fiecare IP e asociat cu domeniul lui. Zgomotul (localhost, reverse lookup) e filtrat |
| **Detalii aplicații** | Pentru fiecare executabil care folosește rețeaua: producător, produs, descriere, versiune, **semnătura digitală Authenticode** (inclusiv fișierele Windows semnate prin catalog) și semnatarul, SHA-256 (cu link VirusTotal), dimensiune, locație. Pentru fiecare proces: contul sub care rulează, procesul părinte, ora pornirii și linia de comandă (vizibilă doar pentru Operator/Admin). Colectate în fundal, o singură dată per fișier |
| **Toate procesele pornite** | ETW kernel (`Process`): fiecare program pornit, cu **linia de comandă** (și pentru procesele de câteva milisecunde, ex. `cmd /c …` lansat de un document), procesul părinte, contul, elevarea (admin) și încercările **blocate**. Fără drepturi de admin: comparație a listei de procese la 2 s. Executabilele noi primesc semnătură + SHA-256 |
| **Pornire automată** | La 10 minute: cheile Run/RunOnce (mașină și fiecare utilizator), Winlogon, dosarele Startup, serviciile (cu `ServiceDll`) și sarcinile programate. Se trimite doar lista schimbată |
| **Porturi în ascultare** | TCP și UDP, cu aplicația și expunerea. Orice port nou deschis devine eveniment |
| **Interfețe de rețea** | Wi-Fi, Ethernet, VPN, adaptoare virtuale |
| **Coadă offline** | Dacă serverul e indisponibil, evenimentele merg în SQLite local (`offline.db`). Supraviețuiesc unei reporniri și se trimit în ordine la reconectare |

### Detecție (server) → alerte live în dashboard
| Detecție | Ce prinde | Severitate |
|---|---|---|
| `threat-intel` | Conexiune cu un IP din feed-uri malițioase | Critic (C2 botnet), Ridicat (Spamhaus), Mediu (Tor) |
| `port-scan-inbound` | Un IP extern atinge peste 10 porturi locale în 60s (răspunsurile UDP NetBIOS/LLMNR/DNS/mDNS/SSDP la întrebările stației sunt excluse) | Ridicat |
| `brute-force` | Peste 10 conexiuni în 2 minute pe RDP, SSH, SMB, WinRM, SQL… | Ridicat |
| `inbound-exposed` | Conexiune din Internet pe un serviciu sensibil | Ridicat |
| `port-scan-outbound` | Stația încearcă peste 20 de porturi pe aceeași țintă | Ridicat |
| `network-sweep` | Stația contactează peste 30 de IP-uri pe același port (vierme, recunoaștere) | Ridicat |
| `lolbin-network` | mshta, rundll32, certutil, regsvr32… comunică pe Internet | Ridicat |
| `new-listener` | Port nou expus în rețea (ridicat dacă e sensibil sau vine dintr-o cale suspectă) | Scăzut / Ridicat |
| `beaconing` | Conectări periodice foarte regulate (tipic C2) | Scăzut / Mediu |
| `suspicious-path` | Aplicație din Temp, Downloads sau Public comunică în rețea | Mediu |
| `risky-port-outbound` | Porturi 4444, 6667, 9001, 1080… | Mediu |
| `data-exfiltration` | Peste 500 MB trimiși de un proces într-o oră | Mediu |
| `dga` | Peste 30 de domenii inexistente interogate în 5 minute | Mediu |
| `agent-offline` | Stația nu mai raportează (agent oprit, posibil tamper) | Ridicat |
| `policy-error` | Politica nu a putut fi aplicată (inclusiv o semnătură invalidă) | Ridicat |
| `app-signature-invalid` | O aplicație care folosește rețeaua are semnătura digitală invalidă (fișier modificat după semnare: binar infectat, falsificat sau „patch-uit”) | Ridicat |
| `geo-watch` | Conexiune către sau dinspre o țară monitorizată (*Integrări → GeoIP*) | Mediu |

**Detecții pe procese** (fiecare cu tehnica MITRE ATT&CK):

| Detecție | Ce prinde | Severitate |
|---|---|---|
| `office-child-process` | Word / Excel / Outlook… pornește cmd, PowerShell, wscript, mshta, rundll32… (macro malițios) – T1204.002, T1566.001 | Ridicat |
| `powershell-encoded` | PowerShell cu `-EncodedCommand` (comanda decodată apare în alertă) – T1059.001, T1027 | Ridicat |
| `powershell-download` | PowerShell care descarcă și rulează cod (`DownloadString` + `IEX`…), verificat și în comanda decodată – T1105 | Ridicat |
| `powershell-suspicious` | PowerShell ascuns, fără restricții (`-nop -w hidden -ep bypass`) | Mediu |
| `lolbin-execution` | certutil `-urlcache/-decode`, bitsadmin `/transfer`, mshta cu http/javascript, regsvr32 `/i:http`, rundll32 `javascript:` – T1105, T1197, T1218 | Ridicat |
| `ransomware-prep` | Ștergerea copiilor Shadow Copy / backup, dezactivarea recuperării (vssadmin, wmic, bcdedit, wbadmin) – T1490 | Critic |
| `credential-dumping` | Furtul parolelor: LSASS (procdump, comsvcs MiniDump), mimikatz, `reg save HKLM\SAM`, ntds.dit – T1003 | Critic |
| `defense-evasion` | Dezactivarea Defender, excepții de scanare, oprirea firewall-ului – T1562.001 | Ridicat |
| `log-clearing` | Ștergerea jurnalelor Windows (`wevtutil cl`, `Clear-EventLog`) – T1070.001 | Ridicat |
| `account-manipulation` | Cont local nou sau adăugat la administratori – T1136.001, T1098 | Ridicat |
| `persistence-command` | `schtasks /create`, `reg add …\Run`, `sc create`, `Register-ScheduledTask` (nu din instalări MSI) | Mediu |
| `script-from-download`, `dropper-execution` | Script .vbs/.js/.hta din Descărcări / Temp / atașamente Outlook; executabil descărcat pornit de un document, script sau shell | Ridicat |
| `discovery-burst` | Cel puțin 3 comenzi de recunoaștere (whoami, net, systeminfo, nltest…) din același proces în 10 minute – T1082, T1087 | Mediu |
| `persistence-new`, `persistence-changed` | Program nou (sau modificat) cu pornire automată: ridicat din AppData/Temp sau dacă e un script, scăzut din Program Files. Componentele Windows sunt ignorate | Scăzut – Ridicat |
| `file-malicious` | Executabil nesemnat (sau cu semnătură invalidă) marcat periculos de VirusTotal după SHA-256; alertă pe fiecare stație unde a fost văzut | Critic |
| `launch-blocked` | Un utilizator a încercat să pornească un program interzis | Scăzut |
| `launch-watch` | Pornirea unui program urmărit (notificare la pornire); o alertă pe zi, contorul crește la fiecare pornire | Scăzut |
| `python-download-exec`, `python-reverse-shell` | Python inline care descarcă și execută cod; conexiune inversă cu shell (socket + dup2/pty) – T1059.006 | Ridicat / Critic |

**Incidente.** Alertele de securitate ale aceleiași stații, apărute la cel mult 2 ore una de alta, sunt grupate într-un **incident**
(*Monitorizare → Incidente*). Incidentul are severitatea maximă a alertelor; 3 tipuri diferite = „atac în mai multe etape” (minim Ridicat),
4 sau mai multe = Critic. Pagina incidentului arată tehnicile MITRE ATT&CK și **cronologia**: procesele (cu linia de comandă și părintele),
alertele la ora procesului care le-a declanșat, site-urile blocate și conexiunile proceselor implicate. Rezolvarea incidentului rezolvă toate
alertele lui, iar un incident se închide singur când toate alertele lui sunt rezolvate. Cererile de deblocare și erorile de politică nu formează incidente.

Alertele sunt **deduplicate**: același eveniment repetat crește un contor, nu creează alerte noi. Fiecare alertă are triaj (Nouă → În analiză → Rezolvată), cu notă și audit. Alertele ridicate și critice apar ca notificări în dashboard. Pragurile se configurează în `NetGuard:Detection` (vezi mai jos).

**Threat intelligence.** Serverul descarcă la fiecare 12h trei liste gratuite, fără cheie de acces:
- [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/) – servere de comandă și control (C2) ale botnet-urilor active;
- [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) – rețele deturnate sau controlate de infractori;
- [Tor exit nodes](https://check.torproject.org/torbulkexitlist) – noduri de ieșire din rețeaua Tor.

Listele se păstrează în cache pe disc. Opțional, ele pot fi **blocate automat** pe toate stațiile (*Setări → Threat intelligence*): în jur de 1700 de IP-uri și rețele, cu Tor exclus.

### Control (blocare)
| Regulă | Detalii |
|---|---|
| **Lista albă de aplicații** | *Stații → stația → Aplicații permise*: doar aplicațiile aprobate pot porni. Trei moduri: **Dezactivat**, **Doar raportare** (nimic blocat; aplicațiile neaprobate apar „ar fi blocată” – pentru a completa lista câteva zile) și **Blocare** (orice aplicație neaprobată e oprită la pornire, utilizatorul primește un mesaj, apare alerta `allowlist-blocked`). Lista arată programele instalate (aprobate pe dosar, deci și după actualizări) și executabilele pornite din alte locuri, cu numărul de porniri; aprobarea se face pe stație, pe grup sau pe toate stațiile, individual, pe selecție, manual (cale) sau „aprobă tot ce s-a folosit în ultimele 30 de zile”. Modul se setează pe stație sau implicit pentru toate stațiile. Mereu permise: `C:\Windows`, Microsoft Defender, agentul NetGuard și pornirile conturilor de sistem (servicii, actualizări, instalări). Aprobările prea largi (rădăcina discului, Program Files, profiluri, AppData) sunt refuzate. Aplicațiile deja deschise nu sunt închise la activarea blocării. Necesită agentul 0.7.0 |
| **Execuție interzisă în dosare** | *Stații → stația → Execuție interzisă* (sau *Politici*, tipul „Execuție interzisă într-un dosar”): din dosarele alese nu poate rula nimic – programe (.exe, .scr, .com, .pif), instalatoare (.msi, .msp), scripturi de orice tip (.ps1, .bat, .cmd, .vbs, .js, .wsf, .hta, .py, .jar, .reg…) și biblioteci rulate prin rundll32 / regsvr32. Două niveluri: **Windows refuză pornirea** prin Software Restriction Policies (reguli de cale „Nepermis”, fără DLL-uri; dacă stația are deja SRP din GPO, NetGuard nu le atinge) și **agentul oprește imediat** orice proces din dosar sau orice interpretor (python, java, node, wscript, mshta, msiexec, rundll32…) care primește un fișier de acolo – și pentru **unități amovibile** (USB, CD/DVD, ISO montat) și **partajări de rețea**, pe care SRP nu le acoperă. Dosarele: absolute (`D:\Primite\`, `\\server\share\`) sau ale fiecărui utilizator (`%USERPROFILE%\Downloads\`, `%TEMP%\`, `%APPDATA%\`, `%LOCALAPPDATA%\…`, `%PUBLIC%\`). Propuneri gata făcute (Descărcări, USB, atașamente Outlook, Coșul de reciclare, Public, Temp, AppData, Desktop, rețea), fiecare cu **impactul**: ce a rulat de acolo în ultimele 30 de zile și ar fi blocat. Utilizatorul primește un mesaj, fiecare încercare devine alerta `exec-folder-blocked` (și apare în „Încercări blocate”, inclusiv cele refuzate direct de Windows, din jurnalul Application). Refuzate: discuri întregi, Windows, Program Files, ProgramData, profilul întreg. Conturile de sistem nu sunt oprite de agent. Necesită agentul 0.9.0 |
| **Verificarea linkului complet** | *Verificare linkuri → Verificarea linkului complet*: NetGuard verifică **linkul întreg**, nu doar domeniul (ex. o pagină de phishing pe un site altfel curat). Ordinea: baza NetGuard (verdicte anterioare, marcaje manuale, site-uri periculoase cunoscute) → raportul existent la VirusTotal, căutat **după SHA-256** (linkul nu pleacă) → **scanare nouă** la VirusTotal (opțional), timp în care utilizatorul vede „Se verifică linkul…”; linkul curat se deschide singur, cel periculos e înlocuit de pagina de blocare, iar administratorul primește alerta `malicious-link`. Două căi: (1) **linkuri din programe** (Outlook, Word, PDF, Telegram…) – agentul vede linkul în linia de comandă a browserului (orice browser, fără extensie) și ține răspunsul DNS până la verdict (câteva secunde); dacă scanarea durează mai mult, pagina se deschide, iar la verdictul „periculos” utilizatorul e avertizat și site-ul e blocat temporar; (2) **extensia NetGuard pentru Chrome / Edge** (dosarul `extension`) – orice link nou din browser (Gmail, Outlook web, site-uri) trece prin pagina de verificare; agentul o configurează automat prin politica browserului (adresa locală 127.0.0.1:48653 și un token). Instalare: Chrome Web Store / Edge Add-ons (oricare stație), găzduită pe serverul NetGuard (`/ext/update.xml`, doar stații în domeniu / MDM) sau manual pentru test („Încarcă extensia neîmpachetată”). Pachetele: `python scripts\pack-extension.py` (cheia privată în `extension-key\` – păstreaz-o). Istoricul linkurilor, cu marcaj manual sigur / periculos, e pe aceeași pagină. **Ce linkuri se verifică**: toate linkurile sau **doar cele deschise din site-urile indicate** (ex. gmail.com, mail.exemplu.md, mail.ru – subdomeniile incluse; gmail.com acoperă automat mail.google.com, outlook.com → outlook.office.com etc.), inclusiv redirecționările care urmează imediat după clic; opțional și linkurile deschise din programe. Necesită agentul 0.10.0 (lista surselor: agentul 0.11.1 + extensia 1.2.0) |
| **Fișiere descărcate periculoase** | *Verificare linkuri → Fișiere descărcate*: fișierele descărcate de pe internet (orice browser; Windows le marchează cu linkul de descărcare și pagina sursă – Mark-of-the-Web) sunt verificate de server: linkul fișierului, pagina de pe care a fost descărcat și amprenta fișierului (SHA-256 la VirusTotal). **Blochează descărcările**: extensia oprește descărcarea (o pune pe pauză cât durează scanarea unui link nou) și afișează pagina „Descărcare blocată”; agentul mută imediat în carantină fișierul descărcat cu alt browser. **Elimină ulterior**: fișierele rămân urmărite N zile (implicit 7); dacă sursa sau fișierul sunt detectate mai târziu ca periculoase (scanare terminată, marcaj manual, site devenit periculos), fișierul e mutat în carantină și utilizatorul e anunțat. Carantina: `ProgramData\NetGuard\quarantine` (fișierul redenumit `.ngq` + metadate `.json`, recuperabil). Alerte `malicious-download` și istoricul pe aceeași pagină. Necesită agentul 0.11.0 și extensia 1.1.0 |
| **Rețea locală** | *Stații → stația → Rețea locală*: adresele din rețeaua locală (alte calculatoare, imprimante, routere) și grupurile multicast / broadcast cu care stația a comunicat în ultima oră / 24 h / 7 / 30 de zile: numărul conexiunilor (de ieșire / de intrare), porturile, aplicația de pe stație (cu calea), traficul, prima / ultima conexiune; stațiile NetGuard sunt recunoscute după IP. **Servicii folosite în rețeaua locală**: fiecare port explicat (SSDP 1900, Delivery Optimization 7680, SMB 445, RDP 3389, LLMNR 5355, NetBIOS…) cu **utilitatea** (necesar / util / opțional / nerecomandat / risc) și recomandarea. Acțiuni: **Blochează** adresa, portul sau aplicația (stația, grupul sau toate stațiile; procesele de sistem precum svchost nu pot fi blocate întregi), **Dezactivează serviciul** Windows care face traficul (ex. SSDP Discovery), ștergerea blocării. Funcționează cu datele deja trimise de agent (orice versiune) |
| **Manager de activități** | *Stații → stația → Manager de activități*: procesele stației live (actualizate la ~5 s cât timp pagina e deschisă): CPU, memorie privată, disc, fire, utilizator, ora pornirii, cale, linie de comandă, producător, serviciile găzduite, procese suspendate / cu drepturi de administrator; căutare, filtru utilizatori / sistem, grupare după nume, sortare, plus încărcarea procesorului și a memoriei. Acțiuni: **Încheie activitatea**, **Încheie arborele de procese**, **Suspendă / Reia**, **Prioritate**, **Oprește și interzice pornirea** (regulă „Pornire interzisă”). Tab-ul **Utilizatori**: sesiunile conectate, cu **Mesaj** (fereastră pe ecranul utilizatorului), **Deconectează** și **Deloghează**. Procesele critice Windows (csrss, lsass, winlogon…), un svchost care găzduiește servicii de bază, Microsoft Defender și agentul NetGuard sunt protejate. Agentul verifică numele și ora pornirii, ca să nu atingă alt proces dacă PID-ul a fost refolosit. Necesită agentul 0.8.0 |
| **Servicii** | *Stații → stația → Servicii*: toate serviciile Windows (nume, descriere, stare, tip de pornire, cont, PID, executabil, dependențe), cu filtrele Rulează / Oprite / **Automate oprite** (servicii care ar trebui să ruleze, dar nu rulează). Acțiuni: **Pornește**, **Oprește** (oprește întâi serviciile care depind de el și le arată înainte de confirmare), **Repornește** (le pornește la loc și pe cele dependente), **Pauză / Continuă** și tipul de pornire (**Automat**, **Automat întârziat**, **Manual**, **Dezactivat**). Sunt protejate serviciile de bază Windows (RPC, DCOM, LSM…), filtrarea rețelei (BFE), paravanul de protecție, Microsoft Defender, Centrul de securitate, jurnalele de evenimente și agentul NetGuard: pot fi doar pornite. Toate acțiunile (procese, servicii, sesiuni) sunt comenzi semnate, cer rolul Operator sau Admin, au raportul stației în „Acțiuni recente” și apar în jurnalul de audit. Necesită agentul 0.8.0 |
| **Pornire per aplicație** | În *Stații → stația → Aplicații și internet*, fiecare aplicație are, pe lângă comutatorul de internet, comutatorul **Pornire permisă / interzisă** (regula `BlockAppRun`, pe dosarul sau executabilul aplicației). Agentul oprește procesul imediat ce pornește (ETW kernel) și anunță utilizatorul printr-un mesaj în sesiunea lui; instanțele deja pornite sunt oprite la aplicarea regulii. Alte programe cu același nume de fișier nu sunt afectate. Conturile de sistem nu sunt oprite. Necesită agentul 0.6.0 |
| **Dezinstalare de la distanță** | Butonul de pe fiecare program instalat (doar administratori): **Dezinstalare** – programul de dezinstalare al aplicației, silențios (MSI `/x /qn`, Inno Setup `/VERYSILENT`, NSIS `/S`, `QuietUninstallString`); **Eliminare completă** – dacă dezinstalarea nu reușește: oprește procesele, șterge serviciile, sarcinile programate și pornirea automată care rulează din dosarul programului, dosarul (fișierele folosite – la repornire), scurtăturile (meniul Start, desktop), datele aplicației din profiluri / ProgramData (dosare cu numele exact al programului) și cheile de registry (cheia de dezinstalare, App Paths, `Software\Producător\Program`). Comenzile sunt semnate cu cheia politicilor, valabile 24 h și executate o singură dată; raportul stației apare lângă program și în audit. Protecții: dosarele de sistem și cele care nu poartă numele programului nu sunt șterse; cheile de registry doar la potrivire exactă; dacă cheia de dezinstalare aparține altui program, comanda se oprește |
| **Pornirea programelor** | CMD, PowerShell 5/7, Windows Terminal, scripturi VBScript/JScript (wscript, cscript), Python (python, pythonw, py), HTA (mshta), WSL, editorul de registry sau orice alt `.exe`, fiecare **interzis separat**: pe stație (comutator în *Stații → stația → Procese și terminale*), pe grup sau global (*Politici → Interzice pornirea unui program*). Agentul folosește *Image File Execution Options*: Windows pornește în locul programului agentul, care afișează mesajul de blocare; încercarea apare în Procese și ca alertă. Conturile de sistem (servicii, Windows Update, instalări MSI) pornesc programul normal. Componentele Windows critice (explorer, svchost, msiexec, conhost…) nu pot fi blocate. Pe fiecare program există și **notificare la pornire** (🔔): la fiecare pornire de către un utilizator – sau încercare blocată – primești un mesaj pe Telegram / e-mail (o regulă în *Notificări active*; pornirile conturilor de sistem sunt ignorate). Necesită agentul 0.5.0 (serverul nu trimite aceste reguli agenților mai vechi). `--cleanup` elimină blocările |
| **Site / domeniu** | Prin **filtrul DNS local** al agentului: domeniul și *orice* subdomeniu primesc 0.0.0.0. DoH e dezactivat în Chrome, Edge și Firefox, DoT (853) e blocat, iar DNS-ul direct (port 53) al aplicațiilor e blocat, ca filtrul să nu poată fi ocolit. Fallback: fișierul hosts |
| **Categorie de site-uri** | Reclame/tracking, malware, phishing, adult, jocuri de noroc, rețele sociale, știri false – liste publice actualizate zilnic de server |
| **Țară** | Toate rețelele IPv4/IPv6 ale țării (GeoIP), pe ieșire, intrare sau ambele |
| **IP / rețea** | IP, CIDR, interval sau listă. Pe ieșire, intrare sau ambele |
| **Port** | Port sau interval, TCP și/sau UDP |
| **Aplicație** | Executabilul nu mai are deloc acces la rețea |
| **Internet per aplicație** | Pagina stației → *Aplicații și internet*: toate programele instalate (registry, pentru tot calculatorul și per utilizator) plus aplicațiile portabile văzute în rețea, cu un comutator **Permis / Blocat**. Blocarea se face pe dosarul programului (toate `.exe`, inclusiv cele apărute după actualizări) sau pe executabil. Dosarele Windows, procesele critice și agentul nu pot fi blocate. Regulile pe grup/globale apar ca „blocat prin grup” |
| **Verificare linkuri (VirusTotal)** | Înainte ca un site necunoscut să se deschidă, agentul întreabă serverul, care verifică domeniul la VirusTotal și păstrează verdictul pentru toată organizația. Site-urile periculoase (≥ N motoare) primesc pagina de blocare și sunt blocate pe toate stațiile; alertă High. Fail-open la depășirea timpului/cotei. Verificare manuală a unui link în dashboard. Cheia API rămâne pe server (criptată) |
| **Izolarea stației** | Totul blocat, mai puțin serverul NetGuard, DNS, DHCP, gateway-ul și loopback |
| **Program orar** | Orice regulă poate fi activă doar în anumite zile și ore (ex. social media blocată L–V 09:00–18:00). Se folosește ora locală a stației, iar intervalele pot trece de miezul nopții |
| **Doar pagina / blocare totală** | Implicit, blocarea unui site oprește doar **deschiderea lui în browser**. Resursele pe care alte site-uri le încarcă de pe domeniul blocat (scripturi, imagini, API-uri, butoane „Like”, cadre încorporate) sunt transmise de agent la serverul real, deci alte site-uri funcționează normal. Distincția vine din antetul `Sec-Fetch-Dest` trimis de browser (`document` = pagina); cererile fără acest antet (aplicații) sunt blocate. Opțiunea „Blocare totală” blochează și resursele. Categoriile blochează mereu total. Domeniile separate (ex. `connect.facebook.net`, `fbcdn.net`) nu sunt afectate de regula `facebook.com` |
| **Mai multe site-uri deodată** | La blocarea site-urilor și la excepții: listă separată prin virgulă / rânduri noi sau import dintr-un fișier `.txt` (un site pe rând; acceptă și formatul hosts `0.0.0.0 site.com` și comentarii `#`). Se creează câte o regulă per site, într-o singură actualizare de politică; duplicatele și valorile invalide sunt raportate. Max. 5000 o dată |
| **Excepție (site permis)** | Domeniul și subdomeniile lui rămân accesibile chiar dacă sunt blocate de o regulă globală, de grup sau de o categorie (ex. grupul are „Rețele sociale” blocat, dar o stație are voie pe linkedin.com) |
| **Ținta regulii** | Fiecare regulă se aplică pe **toate stațiile**, pe un **grup** sau pe **o singură stație** |

**Pagina de blocare** (pagina *Pagina de blocare*): când utilizatorul deschide un site blocat, browserul afișează un mesaj
de avertizare (fundal roșu, „ACCES BLOCAT”), nu o eroare de conexiune. Administratorul personalizează
titlul, mesajele, organizația, logo-ul, contactul IT și subsolul, cu previzualizare live. Opțional, pagina arată
motivul (categoria sau descrierea regulii), stația, ora și un cod de referință, plus butonul „Solicită deblocarea” (fără text de completat):
cererea ajunge ca alertă (și pe canalele de notificare), iar din alertă se aprobă cu un clic (excepție pe stație sau global).
- Filtrul DNS răspunde pentru numele blocate cu `127.78.71.1`, unde agentul servește pagina pe 80 și 443. Pagina nu are
  JavaScript (CSP strict), iar cookie-urile site-ului blocat, trimise de browser, nu sunt citite sau jurnalizate.
- Pentru HTTPS, agentul generează pe fiecare stație un CA propriu (cheie criptată DPAPI, `pathLen 0`, EKU doar
  „server authentication”), îl adaugă în rădăcinile de încredere și emite certificate doar pentru numele blocate în acel moment.
  Firefox e configurat să accepte rădăcinile Windows (`ImportEnterpriseRoots`). `--cleanup` scoate CA-ul și șterge cheia.
- Dacă portul 443 e deja folosit de http.sys (de ex. serviciul VPN SSTP / RRAS sau IIS), agentul se înregistrează și el
  în http.sys (port partajat, prefix `https://*:443/`, care nu interceptează URL-urile celorlalte aplicații) și, la prima
  interogare DNS a unui site blocat, creează o legătură TLS SNI (`hostnameport=site:443`) cu un certificat din
  `LocalMachine\My`. Legăturile sunt limitate (cele mai vechi sunt înlocuite), nu se creează pentru reclame și sunt șterse
  la oprirea agentului și la `--cleanup`.
- Verificare pe o stație: `NetGuard.Agent.exe --test-blockpage` (ca Administrator, cu agentul oprit) testează HTTP și HTTPS
  cu validarea reală a certificatului de către Windows.

**Grupuri de stații** (pagina *Grupuri*): de exemplu „Contabilitate”, „Laborator”, „Conducere”. O stație poate fi în mai
multe grupuri și primește: regulile globale + regulile tuturor grupurilor ei + regulile ei individuale. Excepțiile au prioritate
față de orice blocare de site sau de categorie. Membrii se gestionează din pagina grupului sau din pagina stației, iar politica
stațiilor afectate se actualizează în câteva secunde. La ștergerea unui grup se șterg și regulile lui; stațiile rămân.
Excepțiile pentru categorii necesită agent ≥ 0.3.4; agenții mai vechi aplică doar anularea blocărilor de domeniu.

**Cum se aplică pe stație**
- **WFP direct** (implicit): provider și sublayer NetGuard cu greutate maximă și **filtre persistente**, active după repornire,
  chiar dacă Windows Firewall sau agentul sunt opriți. Un BLOCK NetGuard câștigă în fața oricărei reguli „Allow” din Windows Firewall.
  Când agentul rulează ca serviciu, filtrele au un descriptor de securitate care le face **read-only pentru administratori**:
  doar SYSTEM le poate șterge (testat: `--cleanup` rulat ca Administrator e refuzat cu „acces refuzat”).
  Alternativ, `NetGuard:Enforcement = WindowsFirewall`.
- **Filtrul DNS local** ascultă pe `127.0.0.1:53`. Rezolvarea sistemului e dirijată spre el printr-o regulă NRPT pentru „.”,
  fără să schimbe setările plăcilor de rețea. Numele permise sunt trimise serverelor DNS ale stației. Excepțiile pentru portul 53
  sunt într-o sesiune WFP dinamică, deci dacă agentul se oprește stația nu rămâne fără DNS (fail-open).
- **Listele de categorii** sunt descărcate de agent de la server și acceptate doar dacă SHA-256 coincide cu hash-ul din politica semnată.
- **Regulile pe țară** sunt expandate de server în intervale IP; agentul nu are nevoie de baza GeoIP.

### Notificări și SIEM (*Integrări*)
| Canal | Detalii |
|---|---|
| **Telegram** | Bot propriu (token de la @BotFather), către una sau mai multe persoane, grupuri sau canale; butonul *Detectează chat-urile* găsește id-ul după ce scrii `/start` botului |
| **E-mail** | SMTP cu STARTTLS / TLS, autentificare, mai mulți destinatari |
| **Microsoft Teams** | Adaptive Card prin webhook-urile Teams *Workflows* |
| **Slack** | Incoming Webhook |
| **Webhook generic** | JSON, cu semnătură `X-NetGuard-Signature: sha256=<HMAC>` (pentru SOAR / automatizări) |
| **SIEM** | Syslog RFC 5424 pe UDP/TCP, format **CEF** (ArcSight, QRadar, Sentinel, Splunk) sau JSON; opțional și jurnalul de audit |

- Fiecare canal are o severitate minimă, o coadă proprie și reîncercări: un canal căzut nu le întârzie pe celelalte.
- Opțiunea *doar alertele din Notificări active* oprește trimiterea generală pe un canal: el primește doar ce aleg regulile.
- Secretele (tokenul Telegram, parola SMTP, URL-urile Teams/Slack, cheia HMAC) sunt criptate cu Data Protection și nu se mai afișează după salvare.
- Webhook-urile cer HTTPS.

### Notificări active
Pagina *Notificări active* (doar administratori) conține reguli de tipul „când apare o alertă X, trimite-mi un mesaj pe Telegram / e-mail / Teams…”:
- condiții: tipul alertei (sau orice tip), severitatea minimă, stațiile (toate, un grup sau o stație), un text conținut (domeniu, IP, proces);
- canalele alese, chiar dacă severitatea alertei e sub pragul general al canalului;
- **repetări**: dacă aceeași alertă reapare (contorul ×N crește), se trimite din nou, cel mult o dată la intervalul ales (5 min … 1 zi);
- o regulă se creează și direct dintr-o alertă: *Alerte* → alerta → **🔔 Anunță-mă la astfel de alerte** (tipul și stația sunt precompletate);
- formularul arată câte alerte din ultimele 30 de zile s-ar fi potrivit; butonul de test trimite ultima alertă potrivită;
- protecție la avalanșe: cel mult 30 de mesaje pe oră per regulă; o alertă care se potrivește și trimiterii generale, și unei reguli, pleacă o singură dată pe fiecare canal;
- istoricul ultimelor 300 de trimiteri (reușite sau cu eroarea primită) e afișat în pagină.

### GeoIP
- Implicit, baza **DB-IP IP to Country Lite** (CC BY 4.0, fără cont), descărcată lunar de server. Alternativ, propria bază MMDB
  (de ex. MaxMind GeoLite2) prin `NetGuard:GeoIp:DatabasePath`.
- Căutarea se face local, pe server; nicio adresă IP nu pleacă spre un serviciu extern.
- Fiecare conexiune primește țara la ingestie. Dashboard-ul arată țara lângă adresa remote și un top al țărilor.
- **Cine deține IP-ul**: baza **DB-IP IP to ASN Lite** (tot CC BY 4.0, descărcată lunar) dă sistemul autonom și organizația
  (ex. AS15169 *Google LLC*, AS8075 *Microsoft Corporation*, AS13335 *Cloudflare*). Organizația apare sub fiecare destinație,
  poate fi căutată și are propriul top în *Ansamblu*. Adresele interne sunt marcate „Rețea locală”.
  Bază proprie (ex. MaxMind GeoLite2-ASN): `NetGuard:GeoIp:AsnDatabasePath`.

## Securitatea sistemului

**Politici semnate digital (ECDSA P-256)**
- Serverul semnează fiecare politică. Agentul verifică semnătura cu cheia publică primită la înrolare.
- Agentul respinge orice politică:
  - modificată pe drum sau în fișierul local `policy.json`;
  - semnată de alt server;
  - destinată altei stații;
  - mai veche decât cea aplicată (protecție la rollback).
- Cheia privată stă în `src/NetGuard.Server/keys/policy-signing.pem`. **Fă-i backup securizat.** Dacă o pierzi, agenții trebuie reînrolați.

**Roluri**

| Rol | Ce poate face |
|---|---|
| **Admin** | Tot: utilizatori, token, revocare stații, threat intel |
| **Operator** | Monitorizare, blocări, izolare, alerte, audit |
| **Viewer** | Doar citire |

Rolurile sunt verificate la fiecare cerere: dacă rolul unui cont scade sau contul e dezactivat, sesiunile lui deschise sunt invalidate imediat.

**MFA (TOTP, RFC 6238)**
- Compatibil cu Google și Microsoft Authenticator, Authy, Bitwarden.
- Configurare prin cod QR.
- Un cod nu poate fi folosit de două ori (protecție anti-replay).
- Secretele sunt criptate cu ASP.NET Data Protection, iar cheile acestuia sunt protejate cu DPAPI pe Windows.

**Agent**
- Rulează ca LocalSystem, instalat prin MSI, cu repornire automată la cădere.
- Configurarea din `HKLM\SOFTWARE\NetGuard\Agent` (inclusiv token-ul de înrolare) e restricționată de agent la SYSTEM și Administratori.
- Identitatea lui stă în `%ProgramData%\NetGuard`, cu acces doar pentru SYSTEM și Administrators.
- Re-validează local fiecare regulă primită.
- Nu blochează niciodată IP-ul serverului.
- Anti-tamper: la fiecare 60s re-sincronizează regulile; filtrele șterse sau dezactivate local și regula NRPT ștearsă sunt recreate.

**Comunicare – mTLS**
- HTTPS e obligatoriu (cu excepția localhost).
- Serverul are o **CA internă**. Ea emite certificatul HTTPS al serverului și câte un **certificat de client per agent**.
  Agentul generează cheia și trimite doar un CSR; cheia privată rămâne pe stație, criptată cu DPAPI.
- Agenții se conectează pe un endpoint dedicat (`NetGuard:Tls:AgentUrl`, ex. `https://0.0.0.0:5443`), astfel încât browserele
  dashboard-ului nu sunt întrebate niciodată de certificate de client.
- **Prima înrolare**: agentul primește `ServerCaSha256` (din MSI / GPO), descarcă CA și o acceptă doar dacă amprenta coincide.
  După aceea, CA rămâne fixată, iar un server cu alt certificat e respins (anti-MITM).
- Cu `RequireAgentCertificate = true`, fiecare cerere trebuie să aibă certificatul înregistrat al agentului (emis de CA internă,
  CN = ID-ul agentului) **și** cheia agentului. Revocarea stației șterge amprenta, deci certificatul nu mai e acceptat.
- Certificatele sunt valabile 1 an și se reînnoiesc automat cu 30 de zile înainte de expirare. Reînnoirea cere certificatul curent.
- Opțional, *certificate pinning* pe certificatul serverului (`ServerCertSha256`).

**Dashboard**
- Parole hash-uite cu PBKDF2-SHA256 (210.000 iterații).
- Blocare temporară după 5 eșecuri și rate limiting (10 login-uri pe minut per IP).
- Cookie `HttpOnly` + `SameSite=Strict`, plus header anti-CSRF.
- CSP strict.
- `index.html` fără cache, ca după o actualizare browserul să preia imediat noua versiune.

**Date**
- Doar metadate (fără conținutul traficului).
- Retenție configurabilă (implicit 30 de zile).
- **SQLite** (implicit) sau **PostgreSQL** (`NetGuard:Database:Provider = Postgres`).
- Upgrade automat al schemei la pornire, aditiv și fără pierderi de date, pentru ambele baze.

## Structura

```
src/NetGuard.Shared/    contracte agent ↔ server, validarea regulilor, semnarea politicilor
src/NetGuard.Server/
  Detection/            DetectionEngine, ThreatIntel, GeoIp, CategoryService, AlertService (+ AgentHealthService)
  Notifications/        NotificationService (e-mail, Teams, Slack, webhook, syslog CEF/JSON)
  Endpoints/            API agent (mTLS), API admin, API integrări
  Services/             AgentCertificateAuthority (CA internă), Totp, PolicySigningKey, securitate, retenție
  Data/                 model EF Core + SchemaUpgrader (SQLite / PostgreSQL)
src/NetGuard.Agent/
  Monitoring/           EtwSession, FlowTracker, ConnectionMonitor, DnsMonitor, OfflineStore
  Enforcement/          PolicyEnforcer, HostsFile, BrowserPolicies, WindowsFirewall (COM)
  Enforcement/Wfp/      WfpEngine – filtre WFP persistente + sesiune dinamică
  Enforcement/Dns/      DnsSinkhole (resolver local + NRPT), DnsFilter, CategoryStore
installer/              NetGuard.Agent.Installer – MSI (WiX 5)
dashboard/              React + TypeScript (Vite) → build în src/NetGuard.Server/wwwroot
scripts/                install-agent.ps1, uninstall-agent.ps1
```

## Pornire rapidă (dezvoltare)

Cerințe: .NET SDK 10, Node.js 20+.

```powershell
cd dashboard; npm install; npm run build; cd ..      # o singură dată (și după modificări în dashboard)
.\scripts\start-server.ps1                           # → http://localhost:5080 (oprire: Ctrl+C)
```

La prima pornire, serverul afișează în consolă **parola contului `admin`** și generează cheia de semnare a politicilor.
După login, activează MFA din *Setări*.

```powershell
# Agentul pe același PC, într-un PowerShell deschis ca Administrator:
.\scripts\start-agent.ps1 -EnrollmentToken <token din dashboard → Setări>   # prima dată
.\scripts\start-agent.ps1                                                    # următoarele porniri
.\scripts\start-agent.ps1 -Cleanup                                           # elimină regulile aplicate pe PC
```

`start-agent.ps1` publică agentul dacă lipsește și preia automat versiunea nouă din `publish\agent-next`.

## Instalare pe stațiile clienților

**MSI (recomandat, pentru GPO / Intune / SCCM)**

```powershell
dotnet build installer/NetGuard.Agent.Installer -c Release
# → installer/NetGuard.Agent.Installer/bin/x64/Release/NetGuardAgent.msi (agentul e publicat automat, self-contained)

msiexec /i NetGuardAgent.msi /qn SERVERURL=https://netguard.firma.ro:5443 ENROLLMENTTOKEN=<token> SERVERCASHA256=<amprenta CA>
msiexec /x NetGuardAgent.msi /qn   # dezinstalare: oprește serviciul și elimină tot (rulează --cleanup ca SYSTEM)
```

- Amprenta CA și comanda completă se găsesc în *Integrări → mTLS*.
- La upgrade, parametrii omiși sunt preluați din instalarea existentă.
- **Semnează MSI-ul** cu certificatul de code signing al firmei înainte de distribuire (`signtool sign /fd SHA256 /tr <TSA> ...`).

**Script PowerShell (alternativă)**

```powershell
dotnet publish src/NetGuard.Agent -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -o publish/agent
.\scripts\install-agent.ps1 -ServerUrl https://netguard.firma.local:5443 -EnrollmentToken <token> -ServerCaSha256 <amprenta CA>
.\scripts\uninstall-agent.ps1   # curățare completă ca SYSTEM (WFP, firewall, hosts, NRPT, politici browser)
```

Comenzi de administrare ale agentului (ca Administrator / SYSTEM): `NetGuard.Agent.exe --cleanup` (elimină tot ce a aplicat agentul)
și `NetGuard.Agent.exe --wfp-list` (filtrele WFP NetGuard active).

## Configurare server (`appsettings.json` → `NetGuard`)

| Cheie | Implicit | Descriere |
|---|---|---|
| `RetentionDays` | 30 | Cât timp se păstrează telemetria |
| `SigningKeyPath` | `keys/policy-signing.pem` | Cheia de semnare a politicilor |
| `ThreatIntel:Enabled` / `RefreshHours` | true / 12 | Feed-uri threat intel |
| `Detection:InboundScanPorts` | 10 | Porturi distincte în 60s pentru o scanare de intrare |
| `Detection:BruteForceConnections` | 10 | Conexiuni în 2 minute pe un serviciu sensibil |
| `Detection:OutboundScanPorts` / `SweepIps` / `SweepIpsWeb` | 20 / 30 / 150 | Scanare și baleiere din stație |
| `Detection:BeaconMinSamples` | 8 | Eșantioane necesare pentru beaconing |
| `Detection:ExfilMegabytesPerHour` | 500 | Pragul pentru exfiltrare |
| `Detection:DgaFailedDomains` | 30 | Domenii eșuate în 5 minute |
| `Detection:OfflineMinutes` | 3 | După cât timp fără raportare o stație e considerată offline |
| `Database:Provider` / `ConnectionString` | Sqlite / – | `Postgres` + connection string Npgsql pentru PostgreSQL |
| `Tls:AgentUrl` | – | Endpoint HTTPS dedicat agenților (mTLS), ex. `https://0.0.0.0:5443` |
| `Tls:RequireAgentCertificate` | false | Certificat de client obligatoriu (activează după ce toți agenții au certificat) |
| `Tls:Hostnames` | [] | Nume suplimentare pentru certificatul HTTPS emis de CA internă |
| `GeoIp:Enabled` / `AutoDownload` / `DatabasePath` | true / true / – | GeoIP; `DatabasePath` pentru o bază MMDB proprie |
| `Categories:Enabled` / `RefreshHours` | true / 24 | Listele de categorii de site-uri |
| `PublicUrl` | – | Adresa dashboard-ului, pentru linkurile din notificări |

Dacă e configurat un certificat propriu în `Kestrel:Certificates:Default`, el înlocuiește certificatul HTTPS emis de CA internă.

**Opțiuni de agent** (`appsettings.json`, variabile de mediu `NetGuard__*` sau registry-ul scris de MSI):

| Cheie | Implicit | Descriere |
|---|---|---|
| `ServerUrl`, `EnrollmentToken`, `ServerCaSha256`, `ServerCertSha256` | – | Conectare, înrolare și validarea serverului |
| `Enforcement` | `Wfp` | `Wfp` sau `WindowsFirewall` |
| `DnsFilter` | `Sinkhole` | `Sinkhole` (filtru DNS local) sau `Hosts` |
| `StrictDns` | true | Blochează DNS-ul direct (port 53) al aplicațiilor cât timp filtrul DNS e activ |
| `BlockPage` | true | Afișează pagina de blocare (șablonul vine de la server); `false` = doar blocare simplă |
| `BlockPageHttps` | true | Pagina și pe HTTPS, cu un CA local instalat în rădăcinile de încredere ale stației |
| `BlockPageAddress` | `127.78.71.1` | Adresa loopback a paginii de blocare (porturile 80 și 443) |
| `DnsUpstreams` | [] | Servere DNS pentru forward (implicit cele ale plăcilor de rețea) |
| `CollectCommandLines` | true | Trimite linia de comandă a proceselor (poate conține date sensibile; dezactivează dacă politica internă o cere) |
| `IncludeLoopback`, `IncludeMulticast`, `OfflineQueueMaxEvents`, `EtwDebug` | | Captură și diagnostic |

## Producție – checklist

- [ ] `Tls:AgentUrl` configurat, agenții instalați cu `SERVERCASHA256`, apoi `Tls:RequireAgentCertificate = true`.
- [ ] Dashboard prin HTTPS (certificat al firmei în Kestrel sau reverse proxy), `PublicUrl` setat.
- [ ] MSI semnat cu certificatul de code signing al firmei.
- [ ] Notificări către echipa de securitate și export în SIEM.
- [ ] Backup securizat pentru `keys/`: cheia de semnare a politicilor, CA internă și cheile Data Protection (fără ele, secretele MFA și ale notificărilor nu mai pot fi decriptate).
- [ ] MFA activat pentru toate conturile, iar conturile Operator/Viewer în loc de Admin, unde e posibil.
- [ ] Peste aproximativ 50 de stații, PostgreSQL (`Database:Provider = Postgres`).
- [ ] **Juridic (GDPR / Codul muncii):** informarea utilizatorilor, o politică IT și o DPIA. Se colectează doar metadate de rețea.

## Faza 3 – stare

| Obiectiv | Stare |
|---|---|
| Blocare WFP directă, filtre persistente, protecție anti-tamper | ✅ Filtre persistente cu descriptor de securitate (read-only pentru administratori) |
| Resolver DNS local cu categorii de site-uri | ✅ Filtru DNS + NRPT, 7 categorii, blocarea DNS-ului direct |
| PostgreSQL | ✅ Provider configurabil și upgrade aditiv al schemei, testat pe PostgreSQL 17 cu toate testele de server |
| Installer MSI pentru GPO / Intune | ✅ WiX 5, serviciu cu repornire automată, curățare la dezinstalare (semnarea rămâne în sarcina firmei) |
| GeoIP + reguli pe țară | ✅ DB-IP Lite (fără licență) sau MaxMind GeoLite2, alerte pe țări monitorizate |
| mTLS cu certificat per agent | ✅ CA internă, CSR, fixarea CA, reînnoire automată |
| Notificări și export SIEM | ✅ E-mail, Teams, Slack, webhook HMAC, syslog CEF/JSON |

**Rămas pentru o fază următoare**
- **Filtre WFP boot-time** și **serviciu protejat (PPL)**: PPL cere semnătură Microsoft (ELAM). Până la pornirea BFE se aplică doar politica de boot a Windows.
- **Inspecție SNI / HTTPS** pentru blocarea pe URL: necesită un WFP callout driver în kernel, semnat EV.
- **ClickHouse** pentru telemetrie la volum mare și **migrări EF** versionate (acum, doar upgrade aditiv al schemei).
- **Revocare CRL/OCSP**: acum revocarea se face ștergând amprenta certificatului din baza de date.
