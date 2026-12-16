# Extensia NetGuard pentru Chrome și Edge

Extensia (dosarul `extension/`, Manifest V3) completează agentul:
- fiecare link spre un site nou trece prin pagina „Se verifică linkul…” (baza NetGuard + VirusTotal, prin agent și server);
  linkul curat se deschide singur, cel periculos e înlocuit de pagina de blocare a organizației;
- opțional, doar linkurile deschise din site-urile indicate (ex. e-mail web: gmail.com, mail.firma.md);
- descărcările de pe linkuri periculoase sunt oprite (sau puse pe pauză cât durează scanarea).

Extensia vorbește doar cu agentul de pe aceeași stație (`127.0.0.1:48653`). Agentul îi trimite automat adresa și un token
prin politica browserului (`HKLM\SOFTWARE\Policies\Google\Chrome\3rdparty\extensions\<ID>\policy`), deci **extensia
funcționează doar pe stațiile cu agentul NetGuard**.

Setările (în dashboard → *Verificare linkuri*): activarea verificării linkurilor, sursele, așteptarea, blocarea
descărcărilor, ID-ul extensiei și instalarea forțată.

## ID-ul extensiei și cheia

ID-ul unei extensii Chrome rezultă din cheia ei publică. `extension/manifest.json` conține cheia publică a proiectului
original (ID `kodhebkifgckpbgjnmhbjcdoaljhalfp`, valoarea implicită din dashboard), astfel încât extensia încărcată
manual are același ID ca în setări.

Pentru a **semna și găzdui** extensia ai nevoie de cheia privată, care nu e publicată. Creează-ți una proprie:

```bash
python scripts/pack-extension.py
```

La prima rulare (fără `extension-key/netguard-extension.pem`) scriptul:
1. generează o cheie RSA nouă în `extension-key/` – **nu o publica, fă-i backup**;
2. pune cheia publică în `extension/manifest.json` și afișează **ID-ul nou**;
3. creează `publish/extension/netguard-extension.zip` (pentru magazine) și `dashboard/public/ext/netguard.crx` (găzduit de server).

Pune ID-ul nou în dashboard → *Verificare linkuri → ID extensie* și reconstruiește serverul (`docker compose up -d --build`)
ca să servească noul `.crx`. Necesită `openssl` (Linux / macOS: inclus; Windows: inclus în Git for Windows).

## Variante de instalare

### A. Test pe un calculator (încărcare manuală)

1. `chrome://extensions` (sau `edge://extensions`) → **Mod dezvoltator** (dreapta sus).
2. **Încarcă extensia neîmpachetată** → dosarul `extension`.
3. Iconița NetGuard din bara browserului trebuie să arate „Conectat la agent”. Dacă scrie „neconfigurată”: verifică
   agentul, apoi `chrome://policy` → *Reîncarcă politicile*.

> **Nu** bifa „Instalează forțat extensia” în dashboard pentru acest mod: instalarea forțată cu adresa magazinului, pentru
> o extensie nepublicată, face ca Chrome să blocheze extensia încărcată manual („blocată de administrator”).

### B. Chrome Web Store / Edge Add-ons (orice stație)

1. Publică `publish/extension/netguard-extension.zip` (poate fi „nelistată” – vizibilă doar cu linkul).
   Contul de dezvoltator Google costă o singură dată 5 USD; Microsoft Edge Add-ons e gratuit.
2. Magazinul atribuie un **ID nou**: pune-l în dashboard → *ID extensie*, cu adresa de actualizare
   `https://clients2.google.com/service/update2/crx` (Chrome) sau `https://edge.microsoft.com/extensionwebstorebase/v1/crx` (Edge).
3. Bifează **„Instalează forțat extensia în Chrome și Edge”**: agenții adaugă extensia în `ExtensionInstallForcelist`.

### C. Găzduită de serverul NetGuard (stații din domeniu / gestionate MDM)

Chrome și Edge acceptă extensii din afara magazinului **doar** pe calculatoare din domeniu (Active Directory / Entra ID)
sau gestionate prin MDM.
1. `python scripts/pack-extension.py`, apoi `docker compose up -d --build`.
2. Dashboard → *ID extensie*: ID-ul tău; *Adresa de actualizare*: `https://<IP-server>:8443/ext/update.xml`.
3. Stațiile trebuie să aibă încredere în certificatul serverului (CA internă instalată prin GPO – vezi
   [INSTALL-SERVER.md](INSTALL-SERVER.md#certificatul-în-browser)).
4. Bifează instalarea forțată.

## Firefox

Extensia nu există pentru Firefox. Pe stațiile cu Firefox rămân: verificarea linkurilor deschise din programe (agentul),
filtrul DNS (domenii) și verificarea fișierelor descărcate.
