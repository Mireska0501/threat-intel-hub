/* Threat Intel Hub dashboard — vanilla JS, calls the FastAPI backend. */
const view = document.getElementById("view");
const tabs = document.querySelectorAll("#tabs button");
let vulns = [];
let analytics = null;
let watchlist = [];
let currentCve = null;

const esc = (s) =>
  String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));

async function api(path) {
  const r = await fetch(path);
  if (!r.ok) throw new Error(`API ${r.status} on ${path}`);
  return r.json();
}

function priorityBadge(p) {
  const cls = (p || "low").toLowerCase();
  return `<span class="badge ${cls}">${esc(p || "-")}</span>`;
}

function sevBadge(s) {
  const cls = (s || "low").toLowerCase();
  return `<span class="badge ${cls}">${esc(s || "-")}</span>`;
}

function vulnRow(v) {
  return `<tr class="clickable" data-cve="${esc(v.cve_id)}">
    <td><a href="#" data-cve="${esc(v.cve_id)}">${esc(v.cve_id)}</a></td>
    <td>${esc(v.title)}</td>
    <td>${v.cvss_score == null ? "-" : v.cvss_score} ${sevBadge(v.cvss_severity)}</td>
    <td>${v.kev ? '<span class="badge kev">KEV</span>' : "-"}</td>
    <td>${v.epss == null ? "-" : v.epss.toFixed(3)}</td>
    <td>${v.triage_score == null ? "-" : v.triage_score} ${priorityBadge(v.triage_priority)}</td>
  </tr>`;
}

function bindRows() {
  view.querySelectorAll("[data-cve]").forEach((el) => {
    el.addEventListener("click", (e) => {
      e.preventDefault();
      showDetail(el.getAttribute("data-cve"));
    });
  });
}

function barChart(items, maxVal) {
  return items.map(([name, n]) => {
    const w = maxVal ? Math.round((n / maxVal) * 100) : 0;
    return `<div class="bar-row"><span class="name">${esc(name)}</span>
      <div style="flex:1;background:#0f1828;border-radius:4px"><div class="bar" style="width:${w}%"></div></div>
      <span>${n}</span></div>`;
  }).join("");
}

async function loadAll() {
  [vulns, analytics, watchlist] = await Promise.all([
    api("/api/vulnerabilities"),
    api("/api/analytics"),
    api("/api/watchlist").then((d) => d.entries),
  ]);
}

async function showDashboard() {
  const crit = vulns.filter((v) => v.triage_priority === "Critical");
  const queue = [...vulns].sort((a, b) => (b.triage_score || 0) - (a.triage_score || 0)).slice(0, 5);
  view.innerHTML = `
    <div class="warn">Sample data is labelled SAMPLE in the store. Live data needs internet — run <code>threat-intel-hub fetch</code>. Triage is deterministic rule-based scoring, not an ML model.</div>
    <div class="kpis">
      <div class="kpi"><div class="num">${analytics.total}</div><div class="lbl">Vulnerabilities tracked</div></div>
      <div class="kpi"><div class="num">${analytics.kev_count}</div><div class="lbl">In CISA KEV (${analytics.kev_pct}%)</div></div>
      <div class="kpi"><div class="num">${analytics.critical_or_high}</div><div class="lbl">Critical / High priority</div></div>
      <div class="kpi"><div class="num">${watchlist.length}</div><div class="lbl">Watchlist entries</div></div>
    </div>
    <div class="card"><h3>Priority queue — act on these first</h3>
      <table><thead><tr><th>CVE</th><th>Title</th><th>CVSS</th><th>KEV</th><th>EPSS</th><th>Triage</th></tr></thead>
      <tbody>${queue.map(vulnRow).join("")}</tbody></table></div>
    <div class="card"><h3>Severity mix</h3>${barChart(Object.entries(analytics.by_severity), analytics.total)}</div>
    <div class="card"><h3>Recently published</h3>
      <table><thead><tr><th>CVE</th><th>Published</th><th>CVSS</th><th>Triage</th></tr></thead><tbody>
      ${[...vulns].sort((a, b) => (b.published || "").localeCompare(a.published || "")).slice(0, 5).map((v) =>
        `<tr class="clickable" data-cve="${esc(v.cve_id)}"><td>${esc(v.cve_id)}</td><td>${esc(v.published || "-")}</td><td>${v.cvss_score ?? "-"}</td><td>${v.triage_score ?? "-"} ${priorityBadge(v.triage_priority)}</td></tr>`).join("")}
      </tbody></table></div>`;
  bindRows();
}

function filterState() {
  return {
    q: (document.getElementById("f-q") || {}).value || "",
    sev: (document.getElementById("f-sev") || {}).value || "",
    kev: (document.getElementById("f-kev") || {}).checked || false,
    wl: (document.getElementById("f-wl") || {}).checked || false,
    minEpss: parseFloat((document.getElementById("f-epss") || {}).value || "0") || 0,
  };
}

function applyFilters() {
  const f = filterState();
  let list = vulns.filter((v) => {
    if (f.sev && (v.cvss_severity || "").toLowerCase() !== f.sev) return false;
    if (f.kev && !v.kev) return false;
    if (f.minEpss && (v.epss || 0) < f.minEpss) return false;
    if (f.q) {
      const hay = `${v.cve_id} ${v.title} ${v.description}`.toLowerCase();
      if (!hay.includes(f.q.toLowerCase())) return false;
    }
    return true;
  });
  const tbody = document.getElementById("vuln-rows");
  if (tbody) {
    tbody.innerHTML = list.length ? list.map(vulnRow).join("") : `<tr><td colspan="6" class="muted">No vulnerabilities match these filters.</td></tr>`;
    bindRows();
  }
  return list;
}

async function showVulns() {
  view.innerHTML = `
    <div class="card"><div class="filters">
      <input id="f-q" type="search" placeholder="Search CVE, title, description…">
      <select id="f-sev"><option value="">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select>
      <label><input id="f-kev" type="checkbox"> KEV only</label>
      <label><input id="f-wl" type="checkbox"> Watchlist only</label>
      <input id="f-epss" type="number" min="0" max="1" step="0.1" placeholder="Min EPSS (0–1)" style="width:130px">
      <button id="f-export-csv">Export CSV</button>
      <button id="f-export-json">Export JSON</button>
    </div>
    <table><thead><tr><th>CVE</th><th>Title</th><th>CVSS</th><th>KEV</th><th>EPSS</th><th>Triage</th></tr></thead>
    <tbody id="vuln-rows"></tbody></table></div>`;
  ["f-q", "f-sev", "f-kev", "f-wl", "f-epss"].forEach((id) =>
    document.getElementById(id).addEventListener("input", () => applyFilters()));
  document.getElementById("f-export-csv").addEventListener("click", () => { window.location = "/api/export?format=csv"; });
  document.getElementById("f-export-json").addEventListener("click", () => { window.location = "/api/export?format=json"; });
  applyFilters();
}

async function showDetail(cveId) {
  if (cveId) currentCve = cveId;
  if (!currentCve) {
    view.innerHTML = `<div class="card"><p>Pick a CVE from the <b>Vulnerabilities</b> tab, or type one below.</p>
      <div class="filters"><input id="d-cve" placeholder="CVE-2024-21893"><button id="d-go">Open</button></div></div>`;
    document.getElementById("d-go").addEventListener("click", () => showDetail(document.getElementById("d-cve").value.trim().toUpperCase()));
    return;
  }
  let d;
  try {
    d = await api(`/api/vulnerabilities/${encodeURIComponent(currentCve)}`);
  } catch (e) {
    view.innerHTML = `<div class="card"><p>${esc(currentCve)} was not found in the store.</p></div>`;
    return;
  }
  const t = d.triage;
  view.innerHTML = `
    <div class="card">
      <h2>${esc(d.cve_id)} ${priorityBadge(d.triage_priority)}</h2>
      <p><b>${esc(d.title)}</b></p>
      <p>${esc(d.description)}</p>
      <p class="muted">Published ${esc(d.published || "-")} · CWE: ${esc((d.cwe_ids || []).join(", ") || "none")} · CVSS ${d.cvss_score ?? "-"} (${esc(d.cvss_severity || "-")}) · KEV: ${d.kev ? "yes" : "no"} · EPSS ${d.epss ?? "-"} (percentile ${d.epss_percentile ?? "-"})${d.is_sample ? " · SAMPLE DATA" : ""}</p>
    </div>
    <div class="card"><h3>AI Triage — ${t.score}/100 (${esc(t.priority)})</h3>
      <p class="muted">Deterministic scoring: CVSS × 4 (max 40) + KEV 30 + EPSS × 20 (max 20) + watchlist 10. Not an ML model.</p>
      ${barChart(Object.entries(t.breakdown), 40)}
      <ul class="tight">${t.reasons.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
      ${d.watchlist_matches && d.watchlist_matches.length ? `<p>Watchlist matches: ${d.watchlist_matches.map(esc).join(", ")}</p>` : ""}
    </div>
    <div class="card"><h3>Remediation plan (template)</h3>
      ${d.remediation.steps.map((s) => `<p><b>[${esc(s.phase)}]</b> ${esc(s.text)}</p>`).join("")}
      <p class="muted">Generated plans (DeepSeek) need DEEPSEEK_API_KEY and are optional — see the CLI <code>triage --generate</code>.</p>
    </div>
    <div class="card"><h3>MITRE ATT&amp;CK (curated subset)</h3>
      ${d.attack_techniques && d.attack_techniques.length
        ? `<ul class="tight">${d.attack_techniques.map((a) => `<li><b>${esc(a.technique_id)}</b> ${esc(a.name)} — ${esc(a.tactic)}</li>`).join("")}</ul>`
        : `<p class="muted">No ATT&amp;CK mapping for this CVE's CWEs in the curated subset.</p>`}
    </div>
    <div class="card"><h3>Indicators of Compromise</h3>
      ${d.iocs && d.iocs.length
        ? `<table><thead><tr><th>Type</th><th>Value</th><th>Source</th></tr></thead><tbody>${d.iocs.map((i) => `<tr><td>${esc(i.kind)}</td><td><code>${esc(i.value)}</code></td><td class="muted">${esc(i.source)}</td></tr>`).join("")}</tbody></table>`
        : `<p class="muted">No IoCs extracted from this CVE's description or references.</p>`}
    </div>
    <div class="card"><h3>References</h3><ul class="tight">${(d.references || []).map((r) => `<li><a href="${esc(r)}" target="_blank" rel="noreferrer">${esc(r)}</a></li>`).join("")}</ul></div>`;
}

async function showWatchlist() {
  view.innerHTML = `
    <div class="card"><h3>Watchlist — technologies you care about</h3>
      <p class="muted">Matching is case-insensitive: a CVE matches when both vendor and product appear in its description, title or references. Share the list by copying <code>watchlist.json</code> to your team.</p>
      <table><thead><tr><th>Vendor</th><th>Product</th><th>Note</th></tr></thead><tbody>
      ${watchlist.map((e) => `<tr><td>${esc(e.vendor)}</td><td>${esc(e.product)}</td><td class="muted">${esc(e.note || "")}</td></tr>`).join("") || `<tr><td colspan="3" class="muted">Watchlist is empty.</td></tr>`}
      </tbody></table></div>
    <div class="card"><h3>Add an entry</h3>
      <div class="filters"><input id="w-vendor" placeholder="Vendor, e.g. Apache"><input id="w-product" placeholder="Product, e.g. Log4j"><input id="w-note" placeholder="Note (optional)"><button id="w-add">Add</button></div>
      <p id="w-msg" class="muted"></p></div>
    <div class="card"><h3>Watched vulnerabilities</h3>
      <div id="w-watched"><p class="muted">Loading…</p></div></div>`;
  const watched = await api("/api/vulnerabilities?watchlist_only=true").catch(() => []);
  const wBox = document.getElementById("w-watched");
  if (wBox) {
    wBox.innerHTML = watched.length
      ? `<table><thead><tr><th>CVE</th><th>Title</th><th>Triage</th></tr></thead><tbody>${watched.map((v) => `<tr class="clickable" data-cve="${esc(v.cve_id)}"><td>${esc(v.cve_id)}</td><td>${esc(v.title)}</td><td>${v.triage_score ?? "-"} ${priorityBadge(v.triage_priority)}</td></tr>`).join("")}</tbody></table>`
      : `<p class="muted">No stored CVE matches the watchlist yet. Add entries above, then fetch or load sample data.</p>`;
    bindRows();
  }
  document.getElementById("w-add").addEventListener("click", async () => {
    const vendor = document.getElementById("w-vendor").value.trim();
    const product = document.getElementById("w-product").value.trim();
    const note = document.getElementById("w-note").value.trim();
    const msg = document.getElementById("w-msg");
    if (!vendor || !product) { msg.textContent = "Vendor and product are required."; return; }
    const r = await fetch("/api/watchlist", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ vendor, product, note }) });
    if (r.ok) {
      watchlist = (await r.json()).entries;
      msg.textContent = `Added ${vendor}:${product}.`;
      showWatchlist();
    } else {
      msg.textContent = `Failed to add (${r.status}).`;
    }
  });
}

async function showAnalytics() {
  const a = analytics;
  view.innerHTML = `
    <div class="kpis">
      <div class="kpi"><div class="num">${a.total}</div><div class="lbl">Total CVEs</div></div>
      <div class="kpi"><div class="num">${a.kev_count}</div><div class="lbl">KEV (${a.kev_pct}%)</div></div>
      <div class="kpi"><div class="num">${a.critical_or_high}</div><div class="lbl">Critical / High</div></div>
    </div>
    <div class="card"><h3>By priority</h3>${barChart(Object.entries(a.by_priority), a.total)}</div>
    <div class="card"><h3>EPSS buckets</h3>${barChart(Object.entries(a.epss_buckets), a.total)}</div>
    <div class="card"><h3>Top CWEs</h3>${barChart(a.top_cwes.map((x) => [x.cwe, x.count]), (a.top_cwes[0] || {}).count || 1)}</div>
    <div class="card"><h3>CVEs by month</h3>${barChart(Object.entries(a.by_month), Math.max(...Object.values(a.by_month), 1))}</div>
    <div class="card"><h3>Top ATT&amp;CK techniques</h3>${barChart(a.top_attack_techniques.map((x) => [x.technique, x.count]), (a.top_attack_techniques[0] || {}).count || 1)}</div>`;
}

function showDesign() {
  view.innerHTML = `
    <div class="card"><h3>System Design</h3>
    <h4>Data sources (all free, no key required for the core feeds)</h4>
    <ul class="tight">
      <li><b>NVD API 2.0</b> — CVE details, CVSS, CWE, references. No key: 5 requests / 30 s (the fetcher sleeps 6 s between calls); <code>NVD_API_KEY</code> raises the limit to 50 / 30 s.</li>
      <li><b>CISA KEV</b> — free JSON feed of known-exploited vulnerabilities, no key.</li>
      <li><b>FIRST EPSS</b> — free API, no key, batch lookup of 100 CVEs per call.</li>
      <li><b>MITRE ATT&amp;CK</b> — curated local subset (<code>data/attack_mapping.json</code> + <code>data/techniques.json</code>), not the full STIX bundle. Extend by adding mappings.</li>
    </ul>
    <h4>Architecture</h4>
    <pre>fetchers (httpx) → normalizer → SQLite store → triage engine → FastAPI → CLI + dashboard</pre>
    <h4>Triage formula (deterministic, documented)</h4>
    <pre>score = CVSS × 4 (0–40) + KEV 30 + EPSS × 20 (0–20) + watchlist 10
Critical ≥ 80 · High ≥ 60 · Medium ≥ 40 · Low &lt; 40</pre>
    <h4>Honest limitations</h4>
    <ul class="tight">
      <li>Live data needs internet; NVD without a key is rate-limited.</li>
      <li>ATT&amp;CK data is a curated subset; the CWE → technique mapping is approximate.</li>
      <li>Triage is rule-based scoring, not an ML model.</li>
      <li>DeepSeek generation is optional and paid; the key comes only from <code>DEEPSEEK_API_KEY</code>.</li>
      <li>Sample data is labelled SAMPLE — never present it as live intelligence.</li>
      <li>This is a portfolio / learning project, not a commercial threat-intel feed.</li>
    </ul></div>`;
}

const views = { dashboard: showDashboard, vulns: showVulns, detail: () => showDetail(), watchlist: showWatchlist, analytics: showAnalytics, design: showDesign };

tabs.forEach((b) => b.addEventListener("click", async () => {
  tabs.forEach((x) => x.classList.remove("active"));
  b.classList.add("active");
  await views[b.getAttribute("data-view")]();
}));

loadAll().then(showDashboard).catch((e) => {
  view.innerHTML = `<div class="card"><p>Could not load data from the API: ${esc(e.message)}</p>
  <p class="muted">Load sample data first: <code>python -m threat_intel_hub load-sample</code>, then restart the server.</p></div>`;
});
