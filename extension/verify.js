const params = new URLSearchParams(location.search);
const url = params.get("u") || "";
const mode = params.get("m") || "verify";
const $ = (id) => document.getElementById(id);
$("url").textContent = url;

const send = (msg) => new Promise((res) => chrome.runtime.sendMessage(msg, res));

function button(label, cls, onClick) {
  const b = document.createElement("button");
  b.textContent = label;
  if (cls) b.className = cls;
  b.addEventListener("click", onClick);
  $("actions").appendChild(b);
}

// Părăsește pagina: tabul deschis pentru link (din mail, alt program) se închide; altfel revine la pagina anterioară
function goBack() {
  if (history.length > 1) history.back();
  else send({ type: "close" });
}

let cfg = {};
// Antet și subsol ca pe pagina de blocare a administratorului: logo, organizație, contact
function branding() {
  const brand = $("brand");
  brand.textContent = "";
  if (cfg?.logo && /^data:image\/(png|jpeg|webp|svg\+xml);base64,/.test(cfg.logo)) {
    const span = document.createElement("span"); span.className = "logo";
    const img = document.createElement("img"); img.src = cfg.logo; img.alt = cfg.organization || "";
    span.append(img); brand.append(span);
  }
  const org = document.createElement("span"); org.className = "org"; org.textContent = cfg?.organization || "NetGuard";
  brand.append(org);
  const contact = $("contact");
  contact.textContent = "";
  const parts = [cfg?.contactEmail, cfg?.contactPhone && `tel. ${cfg.contactPhone}`].filter(Boolean);
  if (parts.length) contact.textContent = `Asistență: departamentul IT · ${parts.join(" · ")}`;
  $("foot").textContent = cfg?.footer || ((cfg?.organization ? cfg.organization + " · " : "") + "Protejat de NetGuard");
}

async function open() {
  await send({ type: "pass", url });
  location.replace(url);
}

const KICKER = { checking: "Verificare de securitate", suspicious: "Avertisment de securitate", blocked: "Avertisment de securitate" };
function state(kind, title, text, detail) {
  $("card").className = kind;
  $("kicker").textContent = KICKER[kind] || KICKER.checking;
  $("title").textContent = title;
  $("text").textContent = text;
  $("detail").textContent = detail || "";
  $("detail-wrap").classList.toggle("hidden", !detail);
  $("actions").innerHTML = "";
}

// Pagina de blocare a administratorului (același stil ca la site-urile blocate), redată de agent
async function adminPage(v) {
  const html = await send({ type: "page", url, reason: v?.reason || "", file: v?.file });
  if (typeof html !== "string" || !html.startsWith("<!DOCTYPE")) return false;
  const doc = new DOMParser().parseFromString(html, "text/html");
  doc.querySelectorAll("script, form, iframe, object, embed").forEach((e) => e.remove());
  document.documentElement.replaceWith(document.importNode(doc.documentElement, true));
  document.getElementById("ng-leave")?.addEventListener("click", goBack);
  return true;
}

async function blocked(v) {
  if (await adminPage(v)) return;
  document.title = "NetGuard – link blocat";
  state("blocked", "Link periculos – accesul a fost blocat",
    "Pagina conține malware sau phishing. Nu introduceți date (parole, carduri) și nu descărcați fișiere de pe ea.",
    v?.reason ? `Motiv: ${v.reason}.` : "");
  button("Părăsește pagina", "primary", goBack);
}

function suspicious(v) {
  state("suspicious", "Link suspect",
    "Câteva motoare de securitate au semnalat acest link. Deschide-l doar dacă ești sigur de proveniența lui.",
    v?.reason ? `Motiv: ${v.reason}.` : "");
  button("Înapoi", "primary", goBack);
  button("Deschide totuși", "ghost", open);
}

async function run() {
  cfg = (await send({ type: "config" })) || {};
  branding();
  if (mode === "download") {
    // Descărcare oprită de extensie: pagina de blocare a administratorului, cu numele fișierului
    const file = params.get("f") || "fișier";
    const reason = params.get("r") || "";
    if (await adminPage({ reason, file })) return;
    document.title = "NetGuard – descărcare blocată";
    state("blocked", "Descărcare blocată", `Fișierul „${file}” provine de pe un link periculos, iar descărcarea a fost oprită.`, reason ? `Motiv: ${reason}` : "");
    button("Închide", "", goBack);
    return;
  }
  if (mode === "blocked") {
    const v = await send({ type: "check", url });
    if (v?.verdict === "malicious") return blocked(v);
  }
  const started = Date.now();
  const limit = (cfg?.waitSeconds || 45) * 1000;
  while (true) {
    const v = await send({ type: "check", url });
    if (v?.error) {
      // Agentul NetGuard nu răspunde: linkul se deschide (protecția DNS a agentului rămâne activă)
      return cfg?.failClosed ? state("blocked", "Linkul nu a putut fi verificat", "Agentul NetGuard nu răspunde. Încearcă din nou peste un minut.", v.error) : open();
    }
    if (v.verdict === "malicious") return blocked(v);
    if (v.verdict === "suspicious") return suspicious(v);
    if (!v.pending && v.verdict !== "unknown") return open();
    if (!v.pending) {
      // Necunoscut (fără scanare / limita VirusTotal atinsă)
      if (!cfg?.failClosed) return open();
      state("blocked", "Linkul nu a putut fi verificat", "Politica organizației cere verificarea linkurilor înainte de deschidere.", v.reason || "");
      button("Încearcă din nou", "primary", () => location.reload());
      button("Înapoi", "ghost", goBack);
      return;
    }
    const s = Math.round((Date.now() - started) / 1000);
    $("text").textContent = "Linkul e nou: VirusTotal îl scanează acum. Pagina se deschide singură când verificarea se termină.";
    $("detail").textContent = `Au trecut ${s} s (cel mult ${Math.round(limit / 1000)} s)`;
    $("detail-wrap").classList.remove("hidden");
    if (Date.now() - started > limit) {
      if (!cfg?.failClosed) return open();
      state("blocked", "Verificarea durează prea mult", "Linkul nu a putut fi verificat la timp și, conform politicii organizației, nu se deschide.", "");
      button("Încearcă din nou", "primary", () => location.reload());
      button("Înapoi", "ghost", goBack);
      return;
    }
    await new Promise((r) => setTimeout(r, 3000));
  }
}

run();
