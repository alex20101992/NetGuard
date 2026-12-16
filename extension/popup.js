const LABELS = { clean: "sigur", malicious: "periculos", suspicious: "suspect", unknown: "necunoscut", disabled: "dezactivat" };
chrome.runtime.sendMessage({ type: "status" }, (s) => {
  const el = document.getElementById("status");
  if (!s?.configured) {
    el.innerHTML = '<span class="dot off"></span>Neconfigurată: agentul NetGuard nu a transmis setările (politica browserului).';
    return;
  }
  el.innerHTML = s.agent
    ? `<span class="dot on"></span>Activă – agent NetGuard ${s.agent.agent}${s.agent.enabled ? "" : " (verificarea e oprită din consolă)"}`
    : '<span class="dot off"></span>Agentul NetGuard nu răspunde – linkurile nu pot fi verificate acum.';
  const ul = document.getElementById("recent");
  for (const r of s.recent || []) {
    const li = document.createElement("li");
    const v = document.createElement("span");
    v.className = "v-" + r.verdict;
    v.textContent = LABELS[r.verdict] || r.verdict;
    li.append(v, " · " + r.url);
    ul.appendChild(li);
  }
});
