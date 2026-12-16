// NetGuard – verificarea linkurilor înainte de deschidere.
// Pentru fiecare navigare către un site nou (alt site decât pagina curentă, tab nou, link din alt program), tabul trece
// prin pagina „Se verifică linkul…”, care întreabă agentul NetGuard de pe stație (baza NetGuard + VirusTotal, prin server).
// Linkul curat se deschide imediat; cel periculos e înlocuit de pagina de blocare.

const DEFAULTS = { agentUrl: "http://127.0.0.1:48653", token: "", waitSeconds: 45, failClosed: 0 };
const verdicts = new Map(); // link → { v, until }
const passes = new Map();   // tabId → linkul aprobat de pagina de verificare (următoarea navigare trece)
const recent = [];          // ultimele verificări (pentru fereastra extensiei)

async function config() {
  let managed = {};
  try { managed = await chrome.storage.managed.get(null); } catch { /* fără politică */ }
  return { ...DEFAULTS, ...managed };
}

// Organizația și contactul (din pagina de blocare configurată în NetGuard), păstrate 5 minute
let brandCache = null;
async function branding() {
  if (brandCache && brandCache.until > Date.now()) return brandCache.b;
  const c = await config();
  let b = {};
  if (c.token) {
    try {
      const r = await fetch(`${c.agentUrl}/ping?t=${encodeURIComponent(c.token)}`, { cache: "no-store" });
      if (r.ok) { const p = await r.json(); b = { organization: p.organization, contactEmail: p.contactEmail, contactPhone: p.contactPhone, footer: p.footer, logo: p.logo, blockDownloads: !!p.blockDownloads,
        sourceMode: p.sourceMode || "all", sourceSites: Array.isArray(p.sourceSites) ? p.sourceSites : [] }; }
    } catch { /* agentul nu răspunde */ }
  }
  brandCache = { b, until: Date.now() + (b.organization ? 300000 : 30000) };
  return b;
}

function norm(u) {
  try { const x = new URL(u); if (x.protocol !== "http:" && x.protocol !== "https:") return null; x.hash = ""; return x.href; }
  catch { return null; }
}

const SECOND_LEVEL = ["com", "net", "org", "gov", "edu", "ac", "co", "or", "ne", "go", "info", "nom", "ltd", "plc", "sch", "mil"];
function site(host) {
  const p = host.split(".");
  if (p.length <= 2) return host;
  const take = p[p.length - 1].length === 2 && SECOND_LEVEL.includes(p[p.length - 2]) ? 3 : 2;
  return p.slice(-take).join(".");
}

function internal(host) {
  return !host.includes(".") || /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.startsWith("[")
    || /\.(local|lan|internal|localhost|home|corp|intranet|test|invalid|arpa)$/.test(host);
}

const browserName = () => (navigator.userAgent.includes("Edg/") ? "msedge.exe" : "chrome.exe");

async function agentCheck(url) {
  const c = await config();
  if (!c.token) return { url, verdict: "unknown", reason: "extensia nu a primit configurația de la agentul NetGuard", pending: false, source: "extensie", noAgent: true };
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 20000);
  try {
    const r = await fetch(`${c.agentUrl}/check?t=${encodeURIComponent(c.token)}&b=${browserName()}&u=${encodeURIComponent(url)}`,
      { cache: "no-store", signal: ctrl.signal });
    if (!r.ok) throw new Error(`agentul a răspuns ${r.status}`);
    return await r.json();
  } finally { clearTimeout(timer); }
}

async function check(url) {
  const cached = verdicts.get(url);
  if (cached && cached.until > Date.now()) return cached.v;
  const v = await agentCheck(url);
  if (!v.pending && v.verdict !== "unknown") {
    const ttl = v.verdict === "malicious" ? 24 * 3600e3 : 30 * 60e3;
    verdicts.set(url, { v, until: Date.now() + ttl });
    if (verdicts.size > 5000) verdicts.clear();
  }
  if (!v.pending) {
    recent.unshift({ url, verdict: v.verdict, at: Date.now() });
    recent.length = Math.min(recent.length, 20);
  }
  return v;
}

function show(tabId, url, mode) {
  chrome.tabs.update(tabId, { url: chrome.runtime.getURL(`verify.html?m=${mode}&u=${encodeURIComponent(url)}`) });
}

// Înainte de încărcare: site nou → pagina de verificare
// ───────── Sursa linkului (modul „doar linkurile din site-urile indicate”, ex. e-mail web) ─────────
const openers = new Map();    // tab nou → pagina din care a fost deschis (clic cu tab nou / target=_blank)
const fromSource = new Map(); // tab → până când navigările din el (redirecționări, ex. google.com/url?q=) contează ca venite din sursă
const SOURCE_WINDOW = 30000;

chrome.webNavigation.onCreatedNavigationTarget.addListener((d) => {
  openers.set(d.tabId, chrome.tabs.get(d.sourceTabId).then((t) => t.url || "", () => ""));
  if ((fromSource.get(d.sourceTabId) ?? 0) > Date.now()) fromSource.set(d.tabId, Date.now() + SOURCE_WINDOW);
});

const listed = (host, sites) => sites.some((s) => host === s || host.endsWith("." + s));

/** Linkul vine dintr-un site din listă? (pagina curentă a tabului, pagina care a deschis tabul nou sau o redirecționare recentă) */
async function fromListedSource(tabId, tab, sites) {
  if ((fromSource.get(tabId) ?? 0) > Date.now()) return true;
  const candidates = [tab?.url, await (openers.get(tabId) ?? Promise.resolve(""))];
  if (tab?.openerTabId !== undefined) {
    try { candidates.push((await chrome.tabs.get(tab.openerTabId)).url || ""); } catch { /* tab închis */ }
  }
  return candidates.some((u) => {
    const n = norm(u || "");
    return n && listed(new URL(n).hostname, sites);
  });
}

chrome.webNavigation.onBeforeNavigate.addListener(async (d) => {
  if (d.frameId !== 0) return;
  const url = norm(d.url);
  if (!url) return;
  const host = new URL(url).hostname;
  if (internal(host)) return;
  if (passes.get(d.tabId) === url) { passes.delete(d.tabId); return; }
  const cached = verdicts.get(url);
  if (cached && cached.until > Date.now()) {
    if (cached.v.verdict === "malicious") show(d.tabId, url, "blocked");
    return;
  }
  let tab;
  try { tab = await chrome.tabs.get(d.tabId); } catch { return; }
  const prev = norm(tab.url || "");
  // Navigare în același site (după ce site-ul a fost deja deschis): nu verificăm fiecare pagină
  if (prev && site(new URL(prev).hostname) === site(host)) return;
  const c = await config();
  if (!c.token) return; // extensia nu e configurată de agent: nu blocăm nimic
  const info = await branding();
  if (info.sourceMode === "listed") {
    // Doar linkurile deschise din site-urile indicate de administrator (ex. gmail.com, mail.exemplu.md)
    if (!(await fromListedSource(d.tabId, tab, info.sourceSites || []))) return;
    fromSource.set(d.tabId, Date.now() + SOURCE_WINDOW);
  }
  show(d.tabId, url, "verify");
});

// Redirecționări (ex. scurtătoare de linkuri): adresa finală e verificată după încărcare
chrome.webNavigation.onCommitted.addListener(async (d) => {
  if (d.frameId !== 0) return;
  const q = d.transitionQualifiers || [];
  if (!q.includes("server_redirect") && !q.includes("client_redirect")) return;
  const url = norm(d.url);
  if (!url || internal(new URL(url).hostname)) return;
  if ((await config()).token === "") return;
  const info = await branding();
  if (info.sourceMode === "listed" && !((fromSource.get(d.tabId) ?? 0) > Date.now())) return;
  try {
    const v = await check(url);
    if (v.verdict === "malicious") show(d.tabId, url, "blocked");
  } catch { /* agentul nu răspunde */ }
});

chrome.tabs.onRemoved.addListener((tabId) => { passes.delete(tabId); openers.delete(tabId); fromSource.delete(tabId); });

// ───────── Descărcări: linkul fișierului și pagina de pe care e descărcat ─────────
// Periculos → descărcarea e oprită (fișierul parțial e șters) și se afișează pagina de blocare.
// Scanare VirusTotal în curs → descărcarea e pusă pe pauză până la verdict (cel mult cât așteaptă și linkurile).
// Fișierele scăpate (agent oprit, verdict întârziat) sunt verificate și de agent după descărcare.
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function downloadSources(item) {
  const list = [];
  for (const raw of [item.finalUrl || item.url, item.url, item.referrer]) {
    const u = norm(raw && raw.startsWith("blob:") ? raw.slice(5) : raw || "");
    if (u && !internal(new URL(u).hostname) && !list.includes(u)) list.push(u);
  }
  return list;
}

async function downloadVerdict(sources) {
  let pending = false;
  for (const u of sources) {
    const v = await check(u);
    if (v.verdict === "malicious") return { malicious: true, url: u, reason: v.reason };
    pending ||= !!v.pending;
  }
  return { pending };
}

async function stopDownload(item, hit) {
  try { await chrome.downloads.cancel(item.id); } catch { /* deja terminată */ }
  try { await chrome.downloads.erase({ id: item.id }); } catch { /* */ }
  const name = (item.filename || "").split(/[\\/]/).pop() || new URL(item.finalUrl || item.url).pathname.split("/").pop() || "fișier";
  const c = await config();
  fetch(`${c.agentUrl}/download-event?t=${encodeURIComponent(c.token)}&u=${encodeURIComponent(item.finalUrl || item.url)}` +
    `&r=${encodeURIComponent(item.referrer || "")}&f=${encodeURIComponent(name)}&s=${item.fileSize || item.totalBytes || 0}` +
    `&reason=${encodeURIComponent(hit.reason || "")}`, { cache: "no-store" }).catch(() => {});
  chrome.tabs.create({ url: chrome.runtime.getURL(`verify.html?m=download&u=${encodeURIComponent(hit.url)}&f=${encodeURIComponent(name)}&r=${encodeURIComponent(hit.reason || "")}`) });
}

chrome.downloads.onCreated.addListener(async (item) => {
  const c = await config();
  if (!c.token || !(await branding()).blockDownloads) return;
  const sources = downloadSources(item);
  if (!sources.length) return;
  try {
    let v = await downloadVerdict(sources);
    if (v.malicious) return stopDownload(item, v);
    if (!v.pending) return;
    let paused = false;
    try { await chrome.downloads.pause(item.id); paused = true; } catch { /* descărcare care nu poate fi pusă pe pauză */ }
    const until = Date.now() + (c.waitSeconds || 45) * 1000;
    while (v.pending && Date.now() < until) {
      await sleep(3000);
      v = await downloadVerdict(sources);
    }
    if (v.malicious) return stopDownload(item, v);
    if (paused) { try { await chrome.downloads.resume(item.id); } catch { /* anulată între timp */ } }
  } catch { /* agentul nu răspunde: agentul verifică fișierul după descărcare */ }
});

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  switch (msg?.type) {
    case "check":
      check(msg.url).then(reply, (e) => reply({ error: String(e?.message || e) }));
      return true;
    case "pass":
      if (sender.tab?.id !== undefined) passes.set(sender.tab.id, msg.url);
      reply({});
      return false;
    case "config":
      Promise.all([config(), branding()]).then(([c, b]) => reply({ waitSeconds: c.waitSeconds, failClosed: !!c.failClosed, configured: !!c.token, ...b }));
      return true;
    case "page":
      (async () => {
        const c = await config();
        if (!c.token) return null;
        try {
          const kind = msg.file ? `&k=download&f=${encodeURIComponent(msg.file)}` : "";
          const r = await fetch(`${c.agentUrl}/page?t=${encodeURIComponent(c.token)}&u=${encodeURIComponent(msg.url)}&r=${encodeURIComponent(msg.reason || "")}${kind}`, { cache: "no-store" });
          return r.ok ? await r.text() : null;
        } catch { return null; }
      })().then(reply);
      return true;
    case "close":
      if (sender.tab?.id !== undefined) chrome.tabs.remove(sender.tab.id);
      return false;
    case "status":
      (async () => {
        const c = await config();
        if (!c.token) return { configured: false, recent };
        try {
          const r = await fetch(`${c.agentUrl}/ping?t=${encodeURIComponent(c.token)}`, { cache: "no-store" });
          return { configured: true, agent: r.ok ? await r.json() : null, recent };
        } catch { return { configured: true, agent: null, recent }; }
      })().then(reply);
      return true;
  }
  return false;
});
