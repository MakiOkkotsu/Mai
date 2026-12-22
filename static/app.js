// Dashboard logic for index.html.
// - All server calls go through api(), which adds the session token.
// - Buttons use data-action attributes mapped in `actions` (inline onclick is blocked by the CSP).
// - Pass anything from the server or NVD through esc() before it goes into innerHTML.

// Images are under /static/ when served, or next to index.html when it's opened from disk.
const staticAssetBase = window.location.protocol === "file:" ? "" : "/static/";
document.querySelector(".katana-logo").src = `${staticAssetBase}katana.webp`;
document.querySelector('link[rel="icon"]').href = `${staticAssetBase}katana.webp`;
document.querySelector(".reed-art").src = `${staticAssetBase}reed.webp`;

// Page state. Resets on reload; anything that needs to persist is saved by the server.
let inputMode = "manual";
let scansCache = [];
let currentScan = null;
let baselineCveSet = null;
let sevFilter = "ALL";
let focusedLens = false;
let diffActive = false;
let offlineOnly = false;
let hasApiKey = false;
let gradeLabels = false;
let recentReqs = [];

// AI tab state
let aiFeedItems = [];
let aiFeedMap = new Map();
let savedAiItems = [];
let savedAiIds = new Set();
let hiddenAiIds = new Set();
let aiSort = "newest";
let findingSort = "risk";
let aiMeta = null;
let aiFilter = "ALL";
let aiPage = 1;
const AI_PAGE_SIZE = 50;

// ---------- Helpers ----------
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (m) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
}[m]));

const SESSION_TOKEN = document.querySelector('meta[name="mai-session"]')?.content || "";

// fetch wrapper for MAI's API: same-origin only, with the session token attached.
async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  headers.set("X-MAI-Token", SESSION_TOKEN);
  const res = await fetch(path, { ...options, headers, credentials: "same-origin" });
  if (res.status === 403) toast("This MAI session has expired. Reload the MAI window.");
  return res;
}

function errorText(data, fallback) {
  const detail = data && data.detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail) && detail.length) {
    const first = detail[0];
    const field = Array.isArray(first.loc) ? first.loc[first.loc.length - 1] : "";
    return `${field ? `${field}: ` : ""}${first.msg || fallback}`;
  }
  return fallback;
}

const CVE_ID_RE = /^CVE-\d{4}-\d{4,19}$/;

function cveLinkHtml(cveId) {
  const id = String(cveId ?? "");
  if (!CVE_ID_RE.test(id)) return esc(id);
  return `<a class="cve-link" href="https://nvd.nist.gov/vuln/detail/${id}" target="_blank" rel="noopener noreferrer">${id}</a>`;
}

function cmpText(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function cmpMissingLast(a, b, direction) {
  const aMissing = a === null || a === undefined || a === "";
  const bMissing = b === null || b === undefined || b === "";
  if (aMissing || bMissing) return aMissing === bMissing ? 0 : aMissing ? 1 : -1;
  return direction * (typeof a === "number" && typeof b === "number" ? a - b : cmpText(String(a), String(b)));
}

const scoreOf = (item) => (typeof item.score === "number" ? item.score : null);
const epssOf = (item) => (typeof item.epss === "number" ? item.epss : null);

// Orders CVE IDs by year, then by number (CVE-2026-9999 before CVE-2026-10000).
const cveKey = (item) => {
  const m = /^CVE-(\d{4})-(\d+)$/i.exec(String(item.cve_id || ""));
  return m ? Number(m[1]) * 1e9 + Number(m[2]) : null;
};

const kevFirst = (a, b) => Number(Boolean(b.is_kev)) - Number(Boolean(a.is_kev));

// Sort modes for the findings table and the AI tab. Keys match the <select> option values.
const SORTERS = {
  risk: (a, b) => kevFirst(a, b) || cmpMissingLast(scoreOf(a), scoreOf(b), -1),
  newest: (a, b) => cmpMissingLast(a.published, b.published, -1) || cmpMissingLast(scoreOf(a), scoreOf(b), -1),
  oldest: (a, b) => cmpMissingLast(a.published, b.published, 1) || cmpMissingLast(scoreOf(a), scoreOf(b), -1),
  score_desc: (a, b) => cmpMissingLast(scoreOf(a), scoreOf(b), -1) || cmpMissingLast(a.published, b.published, -1),
  score_asc: (a, b) => cmpMissingLast(scoreOf(a), scoreOf(b), 1) || cmpMissingLast(a.published, b.published, -1),
  kev: (a, b) => kevFirst(a, b) || cmpMissingLast(a.published, b.published, -1),
  epss: (a, b) => cmpMissingLast(epssOf(a), epssOf(b), -1) || cmpMissingLast(a.published, b.published, -1),
  epss_asc: (a, b) => cmpMissingLast(epssOf(a), epssOf(b), 1) || cmpMissingLast(a.published, b.published, -1),
  id_desc: (a, b) => cmpMissingLast(cveKey(a), cveKey(b), -1),
  id_asc: (a, b) => cmpMissingLast(cveKey(a), cveKey(b), 1),
  component: (a, b) =>
    cmpText(String(a.component ?? "").toLowerCase(), String(b.component ?? "").toLowerCase()) ||
    cmpMissingLast(scoreOf(a), scoreOf(b), -1),
};

// Clickable AI table headers: each column has a [descending, ascending] pair of sort modes.
const AI_COLUMN_SORTS = {
  id: ["id_desc", "id_asc"],
  score: ["score_desc", "score_asc"],
  epss: ["epss", "epss_asc"],
  published: ["newest", "oldest"],
};

function setAiSort(mode) {
  aiSort = mode;
  aiPage = 1;
  document.getElementById("aiSort").value = mode;
  renderAiTable();
  savePreferences({ ai_sort: aiSort });
}

// First click sorts descending; clicking the same column again flips it.
function sortAiByColumn(column) {
  const [desc, asc] = AI_COLUMN_SORTS[column] || [];
  if (!desc) return;
  setAiSort(aiSort === desc ? asc : desc);
}

function updateAiSortArrows() {
  document.querySelectorAll("#viewAi .th-sort").forEach((btn) => {
    const [desc, asc] = AI_COLUMN_SORTS[btn.dataset.arg] || [];
    const dir = aiSort === desc ? "desc" : aiSort === asc ? "asc" : "";
    btn.classList.toggle("sorted", Boolean(dir));
    btn.querySelector(".sort-arrow").textContent = dir === "desc" ? "↓" : dir === "asc" ? "↑" : "↕";
    btn.closest("th").setAttribute("aria-sort", dir === "desc" ? "descending" : dir === "asc" ? "ascending" : "none");
  });
}

function sortItems(items, mode, fallback = "newest") {
  const compare = SORTERS[mode] || SORTERS[fallback];
  return [...items].sort((a, b) => compare(a, b) || cmpText(String(a.cve_id), String(b.cve_id)));
}

function epssText(value) {
  if (typeof value !== "number") return "–";
  return value < 0.001 ? "<0.1%" : `${(value * 100).toFixed(1)}%`;
}

// Severity cell: CVSS version, then the NVD-coloured score pill.
function severityHtml(f) {
  const ver = f.cvss_version && f.cvss_version !== "-" ? `<span class="cvss-ver">V${esc(f.cvss_version)}</span>` : "";
  const score = typeof f.score === "number" ? `${esc(f.score)} ` : "";
  return `${ver}<span class="badge sev-pill b-${esc(f.severity)}">${score}${esc(severityLabel(f.severity))}</span>`;
}

// EPSS as a bare percentage for the AI table; 10% or more is highlighted.
function epssCellHtml(item) {
  const epss = epssOf(item);
  if (epss === null) return `<span class="cell-muted" title="No EPSS score yet. FIRST.org usually scores new CVEs within a few days.">–</span>`;
  const rank = typeof item.epss_percentile === "number" ? Math.floor(item.epss_percentile * 100) : null;
  const tip = "Chance this CVE is exploited in the next 30 days (FIRST.org EPSS)." +
    (rank !== null ? ` More likely than ${rank}% of all CVEs.` : "");
  return `<span class="epss-num ${epss >= 0.1 ? "hot" : ""}" title="${esc(tip)}">${esc(epssText(epss))}</span>`;
}

const mdEscape = (s) => String(s ?? "").replace(/\s+/g, " ").replace(/([\\`*_{}\[\]()<>#+!|~])/g, "\\$1");

// Downloads through api() so the request carries the session token.
async function downloadFile(path, filename) {
  const res = await api(path);
  if (!res.ok) {
    toast("Export failed. Reload MAI and try again.");
    return;
  }
  const url = URL.createObjectURL(await res.blob());
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

function toast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.remove("show"), 2400);
}

// ---------- Navigation ----------
function switchView(name) {
  const map = { scanner: "viewScanner", ai: "viewAi", history: "viewHistory", guide: "viewGuide" };
  const nav = { scanner: "navScanner", ai: "navAi", history: "navHistory", guide: "navGuide" };
  Object.entries(map).forEach(([k, id]) => document.getElementById(id).classList.toggle("active", k === name));
  Object.entries(nav).forEach(([k, id]) => document.getElementById(id).classList.toggle("active", k === name));
  if (name === "guide") decodeCveId();
}

function switchInputTab(next) {
  inputMode = next;
  document.getElementById("tabManual").classList.toggle("active", next === "manual");
  document.getElementById("tabFile").classList.toggle("active", next === "file");
  document.getElementById("manualPane").style.display = next === "manual" ? "block" : "none";
  document.getElementById("filePane").style.display = next === "file" ? "block" : "none";
}

function showError(msg) {
  const box = document.getElementById("errorBox");
  box.textContent = msg || "";
  box.style.display = msg ? "block" : "none";
}

function severityLabel(sev) {
  if (!gradeLabels) return sev;
  const map = { CRITICAL: "SPECIAL GRADE", HIGH: "GRADE 1", MEDIUM: "GRADE 2", LOW: "GRADE 3", UNKNOWN: "UNGRADED" };
  return map[sev] || sev;
}

// Rate limit gauge, drawn as Mai's six-chamber revolver. NVD allows 5 requests per 30s
// without an API key and 50 with one; chambers empty in proportion to the allowance used.
const REVOLVER_CHAMBERS = 6;

function renderGauge() {
  const now = Date.now();
  recentReqs = recentReqs.filter((t) => now - t < 30000);
  const maxSlots = REVOLVER_CHAMBERS;
  const maxReqs = hasApiKey ? 50 : 5;
  const remaining = Math.max(0, maxReqs - recentReqs.length);
  const spentSlots = Math.min(maxSlots, Math.ceil((recentReqs.length / maxReqs) * maxSlots));

  document.getElementById("chambers").innerHTML = Array.from({ length: maxSlots }, (_, i) => {
    if (offlineOnly) return `<span class="chamber offline"></span>`;
    const isSpent = i >= (maxSlots - spentSlots);
    return `<span class="chamber ${isSpent ? "spent" : ""}"></span>`;
  }).join("");

  const status = offlineOnly ? "Offline" : `${remaining}/${maxReqs} requests`;
  document.getElementById("keyStatus").textContent = status;
  document.querySelector(".quota-box").title = `${status}. NIST NVD allows a set number of requests every 30 seconds.`;
}
setInterval(renderGauge, 1500);

// ---------- Scanner toolbar toggles ----------
function toggleOffline() {
  offlineOnly = !offlineOnly;
  const btn = document.getElementById("offlineBtn");
  btn.classList.toggle("warn-on", offlineOnly);
  btn.setAttribute("aria-pressed", String(offlineOnly));
  renderGauge();
  toast(offlineOnly ? "Offline mode on. MAI won't contact NIST." : "Offline mode off");
}

function toggleLens() {
  focusedLens = !focusedLens;
  const btn = document.getElementById("lensBtn");
  btn.classList.toggle("on", focusedLens);
  btn.setAttribute("aria-pressed", String(focusedLens));
  renderTable();
}

// Compares with the previous scan of the same target (or just the previous scan)
// and shows only findings that are new since then.
async function toggleDiff() {
  if (!currentScan) return;
  const prev = scansCache.find((s) => s.id < currentScan.id && s.target_name === currentScan.target_name)
    || scansCache.find((s) => s.id < currentScan.id);
  if (!prev) return;

  diffActive = !diffActive;
  const btn = document.getElementById("diffBtn");
  btn.classList.toggle("on", diffActive);

  if (diffActive) {
    const res = await api(`/api/scans/${prev.id}`);
    if (!res.ok) {
      diffActive = false;
      btn.classList.remove("on");
      return;
    }
    const prevData = await res.json();
    baselineCveSet = new Set(prevData.findings.map((f) => `${f.component}::${f.cve_id}`));
    btn.title = `Showing findings that weren't in scan #${prev.id}`;
  } else {
    baselineCveSet = null;
    btn.title = "";
  }
  renderTable();
}

// ---------- Settings and scan history ----------
async function loadSettings() {
  const res = await api("/api/settings");
  if (!res.ok) return;
  const data = await res.json();
  hasApiKey = data.has_api_key;
  gradeLabels = Boolean(data.grade_labels);
  const sortChanged = data.ai_sort !== aiSort || data.finding_sort !== findingSort;
  aiSort = data.ai_sort || "newest";
  findingSort = data.finding_sort || "risk";
  document.getElementById("aiSort").value = aiSort;
  document.getElementById("findingSort").value = findingSort;

  const legacyGrades = localStorage.getItem("mai_grades");
  if (legacyGrades !== null) {
    localStorage.removeItem("mai_grades");
    if ((legacyGrades === "1") !== gradeLabels) {
      gradeLabels = legacyGrades === "1";
      await savePreferences({ grade_labels: gradeLabels });
    }
  }

  document.getElementById("gradeToggle").checked = gradeLabels;
  applyTheme(data.theme);
  renderGauge();
  if (gradeLabels || sortChanged) {
    renderTable();
    if (aiFeedItems.length || savedAiItems.length) renderAiTable();
  }
}

async function savePreferences(prefs) {
  const res = await api("/api/settings/preferences", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(prefs),
  });
  return res.ok;
}

async function loadHistory() {
  const res = await api("/api/scans");
  if (!res.ok) return;
  const { scans } = await res.json();
  scansCache = scans;
  document.getElementById("navHistCount").textContent = scans.length;
  document.getElementById("clearHistoryBtn").disabled = !scans.length;

  const tbody = document.getElementById("historyBody");
  if (!scans.length) {
    tbody.innerHTML = `<tr><td colspan="9" class="empty">No scans saved yet.</td></tr>`;
    return;
  }

  // Counts stay muted at zero and only take the severity colour when there's something to see.
  const count = (n, colour) => `<td class="cell-num cell-mono" ${n > 0 && colour ? `style="color:var(${colour});"` : ""}>${n}</td>`;
  tbody.innerHTML = scans.map((s) => `
    <tr class="row-compact">
      <td class="cell-mono cell-muted">#${Number(s.id)}</td>
      <td>${esc(s.target_name)}</td>
      <td class="cell-muted">${esc(s.source_type)}</td>
      ${count(Number(s.component_count))}
      ${count(Number(s.finding_count))}
      ${count(Number(s.critical_count) + Number(s.high_count), "--high")}
      ${count(Number(s.kev_count), "--crit")}
      <td class="cell-mono cell-muted">${esc(s.created_at)}</td>
      <td>
        <div class="row-actions">
          <button class="row-btn" data-action="selectScan" data-id="${Number(s.id)}">Open</button>
          <button class="row-btn row-x" data-action="removeScan" data-id="${Number(s.id)}" title="Delete scan #${Number(s.id)}" aria-label="Delete scan #${Number(s.id)}">×</button>
        </div>
      </td>
    </tr>
  `).join("");
}

// Opens a scan from Scan History in its own window. Inside the desktop app this asks
// desktop.py for a new MAI window; in a normal browser it opens a new tab instead.
async function openScanWindow(id) {
  if (!Number.isInteger(id) || id < 1) return;
  if (window.pywebview?.api?.open_scan) {
    await window.pywebview.api.open_scan(id);
  } else {
    window.open(`/?scan=${id}`, `mai-scan-${id}`);
  }
}

async function selectScan(id) {
  diffActive = false;
  baselineCveSet = null;
  document.getElementById("diffBtn").classList.remove("on");
  document.getElementById("diffBtn").title = "";

  const res = await api(`/api/scans/${id}`);
  if (!res.ok) return;
  currentScan = await res.json();
  renderScan();
  switchView("scanner");
}

async function removeScan(id) {
  const res = await api(`/api/scans/${id}`, { method: "DELETE" });
  if (!res.ok) return;
  if (currentScan && currentScan.id === id) {
    currentScan = null;
    renderScan();
  }
  loadHistory();
  toast(`Scan #${id} deleted`);
}

async function clearHistory() {
  if (!scansCache.length) return;
  const count = scansCache.length;
  const choice = await askChoice({
    title: "Clear scan history?",
    message: `This permanently deletes all ${count} saved scan${count === 1 ? "" : "s"} and their findings. ` +
      "Export any reports you want to keep first. Your Saved AI CVEs are not affected.",
    choices: [
      { label: "Cancel", value: null, className: "btn btn-ghost" },
      { label: `Delete ${count} scan${count === 1 ? "" : "s"}`, value: "clear", className: "btn btn-ghost danger" },
    ],
  });
  if (choice !== "clear") return;
  const res = await api("/api/scans", { method: "DELETE" });
  if (!res.ok) return;
  currentScan = null;
  diffActive = false;
  baselineCveSet = null;
  renderScan();
  await loadHistory();
  toast("Scan history cleared");
}

// ---------- Scanner ----------

// Sends the typed stack or the uploaded file to the server, then shows the saved scan.
async function runScan() {
  showError("");
  const btn = document.getElementById("scanBtn");
  const loader = document.getElementById("loader");
  const targetName = document.getElementById("targetName").value.trim() || "Untitled Audit";

  btn.disabled = true;
  loader.classList.add("active");

  try {
    let res;
    if (inputMode === "manual") {
      const text = document.getElementById("componentsText").value.trim();
      if (!text) throw new Error("Enter at least one software package and version.");
      res = await api("/api/scan/manual", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target_name: targetName, components_text: text, offline_only: offlineOnly }),
      });
    } else {
      const file = document.getElementById("fileInput").files[0];
      if (!file) throw new Error("Choose a dependency file to scan.");
      if (file.size > 5_000_000) throw new Error("Dependency files must be 5 MB or smaller.");
      const fd = new FormData();
      fd.append("target_name", targetName);
      fd.append("offline_only", String(offlineOnly));
      fd.append("file", file);
      res = await api("/api/scan/file", { method: "POST", body: fd });
    }

    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(errorText(data, "Scan failed."));
    for (let i = 0; i < (data.live_requests || 0); i++) recentReqs.push(Date.now());
    renderGauge();

    if (data.skipped_components > 0) {
      const total = data.component_count + data.skipped_components;
      toast(`Scanned the first ${data.component_count} of ${total} components (scan limit)`);
    }

    currentScan = data;
    diffActive = false;
    baselineCveSet = null;
    await loadHistory();
    renderScan();
  } catch (err) {
    showError(err.message);
  } finally {
    btn.disabled = false;
    loader.classList.remove("active");
  }
}

function renderScan() {
  const exportMd = document.getElementById("exportMdBtn");
  const exportCsv = document.getElementById("exportCsvBtn");
  const copyBtn = document.getElementById("copyBountyBtn");
  const diffBtn = document.getElementById("diffBtn");

  if (!currentScan) {
    document.getElementById("kpiComp").textContent = "0";
    document.getElementById("kpiTotal").textContent = "0";
    document.getElementById("kpiCritHigh").textContent = "0";
    document.getElementById("kpiKev").textContent = "0";
    exportMd.disabled = exportCsv.disabled = copyBtn.disabled = diffBtn.disabled = true;
    renderTable();
    return;
  }

  const active = currentScan.findings.filter((f) => !f.dismissed);
  exportMd.disabled = exportCsv.disabled = copyBtn.disabled = false;
  diffBtn.disabled = !scansCache.some((s) => s.id < currentScan.id);

  document.getElementById("kpiComp").textContent = currentScan.component_count;
  document.getElementById("kpiTotal").textContent = active.length;
  document.getElementById("kpiCritHigh").textContent =
    active.filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH").length;
  document.getElementById("kpiKev").textContent = active.filter((f) => f.is_kev).length;

  renderTable();
}

function setFilter(val, el) {
  sevFilter = val;
  el.parentElement.querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
  el.classList.add("active");
  renderTable();
}

async function toggleDismiss(findingId) {
  const res = await api(`/api/findings/${findingId}/dismiss`, { method: "PATCH" });
  if (!res.ok) return;
  const { dismissed } = await res.json();
  const target = currentScan.findings.find((f) => f.id === findingId);
  if (target) target.dismissed = dismissed;
  renderScan();
  toast(dismissed ? "Finding dismissed (excluded from exports)" : "Finding restored");
}

// Applies "High risk only", "New since last scan", the severity chip and search, then sorts. Dismissed rows go last.
function renderTable() {
  const tbody = document.getElementById("findingsBody");
  if (!currentScan) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty">Run a live NIST NVD scan or open an audit from Scan History.</td></tr>`;
    return;
  }

  const q = document.getElementById("searchBox").value.trim().toLowerCase();
  const rows = currentScan.findings.filter((f) => {
    if (focusedLens && !(f.is_kev || (f.score !== null && f.score >= 7.0))) return false;
    if (diffActive && baselineCveSet && baselineCveSet.has(`${f.component}::${f.cve_id}`)) return false;
    if (sevFilter === "KEV" && !f.is_kev) return false;
    if (sevFilter !== "ALL" && sevFilter !== "KEV" && f.severity !== sevFilter) return false;
    if (q && !`${f.component} ${f.cve_id} ${f.cwe || ""} ${f.description}`.toLowerCase().includes(q)) return false;
    return true;
  });

  if (!rows.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty">No matching CVEs for current filters.</td></tr>`;
    return;
  }

  const active = sortItems(rows.filter((f) => !f.dismissed), findingSort, "risk");
  const dismissed = sortItems(rows.filter((f) => f.dismissed), findingSort, "risk");

  tbody.innerHTML = [...active, ...dismissed].map((f) => `
    <tr class="row-compact ${f.dismissed ? "dismissed" : ""}">
      <td class="cell-id">${cveLinkHtml(f.cve_id)}${diffActive ? ` <span class="badge b-NEW">NEW</span>` : ""}</td>
      <td class="desc" data-action="toggleRow" title="Click to show the full description">
        <div class="desc-line">${esc(f.description)}</div>
        <div class="desc-more">
          ${f.cwe ? `<span class="detail-k">Weakness</span> ${esc(f.cwe)}` : ""}
          ${f.cisa_action ? `<div class="cisa-action">CISA action: ${esc(f.cisa_action)}</div>` : ""}
        </div>
      </td>
      <td class="cell-mono">${esc(f.component)}</td>
      <td class="cell-kev">${f.is_kev ? `<span class="badge b-KEV">KEV</span>` : ""}</td>
      <td class="cell-mono cell-muted">${esc(f.published)}</td>
      <td class="cell-num">${severityHtml(f)}</td>
      <td>
        <div class="row-actions">
          <button class="row-btn ${savedAiIds.has(f.cve_id) ? "saved" : ""}" data-action="toggleSaveFinding" data-cve="${esc(f.cve_id)}" title="Save to your watchlist">${savedAiIds.has(f.cve_id) ? "Saved ✓" : "+ Save"}</button>
          <button class="row-btn" data-action="toggleDismiss" data-id="${Number(f.id)}">${f.dismissed ? "Restore" : "Dismiss"}</button>
        </div>
      </td>
    </tr>
  `).join("");
}

// Copies a Markdown summary of the top 20 active findings to the clipboard.
async function copyBountySummary() {
  if (!currentScan) return;
  const active = currentScan.findings.filter((f) => !f.dismissed);
  const lines = [
    `### Vulnerability audit: ${mdEscape(currentScan.target_name)}`,
    `- **Date:** ${mdEscape(currentScan.created_at)}`,
    `- **Components:** ${Number(currentScan.component_count)} | **Active CVEs:** ${active.length}`,
    "",
    ...active.slice(0, 20).map((f) => {
      const id = CVE_ID_RE.test(f.cve_id) ? f.cve_id : mdEscape(f.cve_id);
      const link = CVE_ID_RE.test(f.cve_id) ? ` ([NVD](https://nvd.nist.gov/vuln/detail/${f.cve_id}))` : "";
      const component = String(f.component ?? "").replace(/\s+/g, " ").replace(/`/g, "'");
      return `- **${id}** (${mdEscape(f.severity)}${f.score ? `, CVSS ${Number(f.score)}` : ""}${f.is_kev ? ", CISA KEV" : ""}) on \`${component}\`${link}`;
    }),
  ];
  await navigator.clipboard.writeText(lines.join("\n"));
  toast("Copied Markdown summary");
}

async function exportReport(fmt) {
  if (!currentScan || !["md", "csv"].includes(fmt)) return;
  const id = Number(currentScan.id);
  await downloadFile(`/api/scans/${id}/export/${fmt}`, `mai-scan-${id}.${fmt}`);
}

// ---------- Latest AI CVEs tab ----------
async function loadSavedAiCves() {
  const res = await api("/api/ai-cves/saved");
  if (!res.ok) return;
  const data = await res.json();
  savedAiItems = data.items || [];
  savedAiIds = new Set(savedAiItems.map((x) => x.cve_id));
  document.getElementById("aiSavedTabBtn").textContent = `Saved (${savedAiItems.length})`;
  updateAiControls();
  renderAiTable();
  renderTable();
  const panel = document.getElementById("cveLookupPanel");
  const shown = panel.hidden ? null : lookupItems.get(document.getElementById("cveLookupInput").value.trim().toUpperCase())
    || aiFeedMap.get(document.getElementById("cveLookupInput").value.trim().toUpperCase());
  if (shown) renderLookupItem(shown);
}

async function loadHiddenAiCves() {
  const res = await api("/api/ai-cves/hidden");
  if (!res.ok) return;
  const data = await res.json();
  hiddenAiIds = new Set(data.ids || []);
  updateAiMeta();
  updateAiControls();
  if (aiFeedItems.length) renderAiTable();
}

function visibleAiFeedItems() {
  return aiFeedItems.filter((item) => !hiddenAiIds.has(item.cve_id));
}

function hiddenInFeedCount() {
  return aiFeedItems.length - visibleAiFeedItems().length;
}

function updateAiMeta() {
  if (!aiMeta) return;
  const visible = visibleAiFeedItems().length;
  const hidden = hiddenInFeedCount();
  document.getElementById("navAiCount").textContent = visible;
  document.getElementById("aiMetaStatus").textContent =
    `${visible} AI CVEs from the last 115 days${hidden ? `, ${hidden} hidden` : ""}. ` +
    `Updated ${aiMeta.updated_at}${aiMeta.from_cache ? " (saved copy)" : ""}.` +
    (aiMeta.epss_ok === false ? " EPSS scores are unavailable right now." : "");
}

function updateAiControls() {
  const isSavedView = aiFilter === "SAVED";
  const hidden = hiddenInFeedCount();
  const clearHidden = document.getElementById("aiClearHiddenBtn");
  clearHidden.style.display = !isSavedView && hidden ? "inline-block" : "none";
  clearHidden.textContent = `Clear hidden (${hidden})`;
  document.getElementById("aiExportSavedBtn").style.display = isSavedView ? "inline-block" : "none";
  const clearSaved = document.getElementById("aiClearSavedBtn");
  clearSaved.style.display = isSavedView ? "inline-block" : "none";
  clearSaved.disabled = !savedAiItems.length;
}

async function loadAiFeed(forceRefresh = false) {
  const loader = document.getElementById("aiLoader");
  const btn = document.getElementById("aiRefreshBtn");
  const errBox = document.getElementById("aiErrorBox");
  errBox.style.display = "none";
  loader.classList.add("active");
  btn.disabled = true;

  try {
    const res = await api(`/api/ai-cves?refresh=${forceRefresh}&offline_only=${offlineOnly}`);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(errorText(data, "Failed to fetch AI CVEs from NIST"));

    for (let i = 0; i < (data.live_requests || 0); i++) recentReqs.push(Date.now());
    renderGauge();

    aiFeedItems = data.items || [];
    aiFeedMap = new Map(aiFeedItems.map((item) => [item.cve_id, item]));
    aiMeta = { updated_at: data.updated_at, from_cache: data.from_cache, epss_ok: data.epss_ok };
    updateAiMeta();
    updateAiControls();
    aiPage = 1;
    renderAiTable();
    if (forceRefresh) toast("Refreshed Latest AI CVEs from NIST NVD");
  } catch (err) {
    errBox.textContent = err.message;
    errBox.style.display = "block";
    document.getElementById("aiMetaStatus").textContent = "NIST NVD fetch error";
  } finally {
    loader.classList.remove("active");
    btn.disabled = false;
  }
}

function setAiFilter(val, el) {
  aiFilter = val;
  aiPage = 1;
  document.querySelectorAll(".ai-chip").forEach((c) => c.classList.remove("active"));
  el.classList.add("active");
  updateAiControls();
  renderAiTable();
}

function changeAiPage(delta) {
  aiPage += delta;
  renderAiTable();
}

function savedNote(cveId) {
  const item = savedAiItems.find((x) => x.cve_id === cveId);
  return (item && item.note) || "";
}

async function deleteSavedAiCve(cveId) {
  const res = await api(`/api/ai-cves/saved/${encodeURIComponent(cveId)}`, { method: "DELETE" });
  return res.ok;
}

async function removeSavedAi(cveId) {
  if (!CVE_ID_RE.test(cveId) || !savedAiIds.has(cveId)) return;
  if (savedNote(cveId)) {
    const choice = await askChoice({
      title: `Remove ${cveId} from Saved?`,
      message: "Your note on this CVE will be deleted too.",
      choices: [
        { label: "Cancel", value: null, className: "btn btn-ghost" },
        { label: "Remove", value: "remove", className: "btn btn-ghost danger" },
      ],
    });
    if (choice !== "remove") return;
  }
  if (await deleteSavedAiCve(cveId)) toast(`Removed ${cveId} from Saved`);
  await loadSavedAiCves();
}

// If the CVE is also saved, asks whether to remove it from Saved too.
async function hideAiCve(cveId) {
  if (!CVE_ID_RE.test(cveId)) return;
  let alsoUnsave = false;
  if (savedAiIds.has(cveId)) {
    const choice = await askChoice({
      title: `Hide ${cveId} from the feed?`,
      message: `${cveId} is also in your Saved watchlist. Do you want to remove it from Saved as well?` +
        (savedNote(cveId) ? " Your note on it will be deleted." : ""),
      choices: [
        { label: "Cancel", value: null, className: "btn btn-ghost" },
        { label: "Hide, keep saved", value: "keep", className: "btn btn-ghost" },
        { label: "Hide and remove from Saved", value: "remove", className: "btn btn-ghost danger" },
      ],
    });
    if (!choice) return;
    alsoUnsave = choice === "remove";
  }

  const res = await api("/api/ai-cves/hidden", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ cve_id: cveId }),
  });
  if (!res.ok) return;
  hiddenAiIds.add(cveId);
  if (alsoUnsave) {
    await deleteSavedAiCve(cveId);
    await loadSavedAiCves();
  }
  updateAiMeta();
  updateAiControls();
  renderAiTable();
  toast(alsoUnsave ? `Hid ${cveId} and removed it from Saved` : `Hid ${cveId}. Use Clear hidden to bring it back.`);
}

async function clearHiddenAi() {
  const res = await api("/api/ai-cves/hidden", { method: "DELETE" });
  if (!res.ok) return;
  const restored = hiddenInFeedCount();
  hiddenAiIds = new Set();
  updateAiMeta();
  updateAiControls();
  renderAiTable();
  toast(`${restored} hidden CVE${restored === 1 ? "" : "s"} shown again`);
}

async function clearSavedAi() {
  const count = savedAiItems.length;
  if (!count) return;
  const choice = await askChoice({
    title: "Clear all saved CVEs?",
    message: `This removes all ${count} saved CVE${count === 1 ? "" : "s"} and your notes on them. ` +
      "Use Export Saved MD first if you want to keep a copy.",
    choices: [
      { label: "Cancel", value: null, className: "btn btn-ghost" },
      { label: `Remove ${count}`, value: "clear", className: "btn btn-ghost danger" },
    ],
  });
  if (choice !== "clear") return;
  const res = await api("/api/ai-cves/saved", { method: "DELETE" });
  if (!res.ok) return;
  await loadSavedAiCves();
  toast("Saved watchlist cleared");
}

// Saves a scan finding to the same watchlist as the AI feed, remembering which component it was found in.
async function toggleSaveFinding(cveId) {
  if (!CVE_ID_RE.test(cveId) || !currentScan) return;
  if (savedAiIds.has(cveId)) {
    await removeSavedAi(cveId);
    return;
  }
  const f = currentScan.findings.find((x) => x.cve_id === cveId);
  if (!f) return;
  const item = {
    cve_id: f.cve_id,
    severity: f.severity,
    score: typeof f.score === "number" ? f.score : null,
    cvss_version: f.cvss_version,
    cwe: f.cwe || "",
    is_kev: Boolean(f.is_kev),
    published: f.published,
    description: f.description,
    cisa_action: f.cisa_action || "",
    tags: [],
    component: f.component,
  };
  const res = await api("/api/ai-cves/saved", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(item),
  });
  if (res.ok) {
    toast(`Saved ${cveId} to your watchlist`);
  } else if (res.status !== 403) {
    toast(errorText(await res.json().catch(() => ({})), `Could not save ${cveId}`));
  }
  await loadSavedAiCves();
}

async function toggleSaveAiCve(cveId) {
  if (!CVE_ID_RE.test(cveId)) return;
  if (savedAiIds.has(cveId)) {
    await removeSavedAi(cveId);
    return;
  } else {
    const item = aiFeedMap.get(cveId) || lookupItems.get(cveId);
    if (!item) return;
    const res = await api("/api/ai-cves/saved", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(item),
    });
    if (res.ok) {
      toast(`Saved ${cveId} to Saved tab`);
    } else if (res.status !== 403) {
      toast(errorText(await res.json().catch(() => ({})), `Could not save ${cveId}`));
    }
  }
  await loadSavedAiCves();
}

async function saveAiNote(cveId, noteVal) {
  if (!CVE_ID_RE.test(cveId)) return;
  const res = await api(`/api/ai-cves/saved/${encodeURIComponent(cveId)}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ note: noteVal }),
  });
  if (!res.ok) {
    if (res.status !== 403) toast(errorText(await res.json().catch(() => ({})), "Note could not be saved"));
    return;
  }
  const item = savedAiItems.find((x) => x.cve_id === cveId);
  if (item) item.note = noteVal;
  toast(`Note saved for ${cveId}`);
}

async function exportSavedAiMd() {
  await downloadFile("/api/ai-cves/saved/export/md", "mai-saved-ai-cves.md");
}

// Shows the Saved list when the SAVED chip is active, otherwise the feed minus hidden CVEs.
const TAG_LABELS = { "LLM / AGENTS": "LLMs and agents", INFERENCE: "Inference", "AI / ML": "AI / ML", MCP: "MCP" };

// ---------- Quick CVE lookup in the top bar ----------
// Looks up one CVE ID and shows it in a panel under the box. Results are kept in
// lookupItems so + Save works for CVEs that aren't in the AI feed.
const lookupItems = new Map();

function closeCveLookup() {
  document.getElementById("cveLookupPanel").hidden = true;
}

function showLookupMessage(text) {
  const panel = document.getElementById("cveLookupPanel");
  panel.innerHTML = `<button type="button" class="lookup-close" data-action="closeCveLookup" aria-label="Close">×</button><div class="lookup-msg">${esc(text)}</div>`;
  panel.hidden = false;
}

function renderLookupItem(f) {
  const isSaved = savedAiIds.has(f.cve_id);
  const panel = document.getElementById("cveLookupPanel");
  panel.innerHTML = `
    <button type="button" class="lookup-close" data-action="closeCveLookup" aria-label="Close">×</button>
    <div class="ticker-top">
      ${cveLinkHtml(f.cve_id)}
      ${f.is_kev ? `<span class="badge b-KEV">KEV</span>` : ""}
    </div>
    <div class="ticker-meta">
      <span>${severityHtml(f)}</span>
      <span>EPSS ${epssCellHtml(f)}</span>
      <span class="mono">${esc(f.published)}</span>
      ${f.cwe ? `<span class="mono">${esc(f.cwe)}</span>` : ""}
    </div>
    <p class="lookup-desc">${esc(f.description)}</p>
    ${f.cisa_action ? `<div class="cisa-action">CISA action: ${esc(f.cisa_action)}</div>` : ""}
    <div class="lookup-actions">
      <button class="row-btn ${isSaved ? "saved" : ""}" data-action="toggleSaveAiCve" data-cve="${esc(f.cve_id)}">${isSaved ? "Saved ✓" : "+ Save"}</button>
      <a class="row-btn" href="https://nvd.nist.gov/vuln/detail/${esc(f.cve_id)}" target="_blank" rel="noopener noreferrer" style="text-decoration:none;">Open on NVD</a>
      <a class="row-btn" href="https://www.cve.org/CVERecord?id=${esc(f.cve_id)}" target="_blank" rel="noopener noreferrer" style="text-decoration:none;">Open on CVE.org</a>
    </div>
  `;
  panel.hidden = false;
}

async function lookupCve() {
  const input = document.getElementById("cveLookupInput");
  const cveId = input.value.trim().toUpperCase();
  if (!cveId) return closeCveLookup();
  if (!CVE_ID_RE.test(cveId)) {
    return showLookupMessage("Enter a CVE ID such as CVE-2024-3094.");
  }
  input.value = cveId;
  const known = lookupItems.get(cveId) || aiFeedMap.get(cveId);
  if (known) return renderLookupItem(known);

  showLookupMessage(`Looking up ${cveId}…`);
  try {
    const res = await api(`/api/cve/${encodeURIComponent(cveId)}?offline_only=${offlineOnly}`);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) return showLookupMessage(errorText(data, `Could not look up ${cveId}.`));
    for (let i = 0; i < (data.live_requests || 0); i++) recentReqs.push(Date.now());
    renderGauge();
    lookupItems.set(cveId, data.item);
    if (input.value.trim().toUpperCase() === cveId) renderLookupItem(data.item);
  } catch {
    showLookupMessage(`Could not look up ${cveId}. Check your connection and try again.`);
  }
}

document.getElementById("cveLookupInput").addEventListener("keydown", (e) => {
  if (e.key === "Enter") { e.preventDefault(); lookupCve(); }
  if (e.key === "Escape") { closeCveLookup(); e.target.blur(); }
});
document.addEventListener("mousedown", (e) => {
  if (!e.target.closest(".cve-lookup")) closeCveLookup();
});

// ---------- Live AI CVE card on the Scanner tab ----------
// Cycles through the newest AI CVEs from the feed. Pauses while hovered or focused,
// while the window is hidden, and when another tab is open.
const TICKER_SIZE = 8;
const TICKER_MS = 7000;
let tickerItems = [];
let tickerIndex = 0;
let tickerPaused = false;

function renderAiTicker() {
  const items = sortItems(visibleAiFeedItems(), "newest").slice(0, TICKER_SIZE);
  const changed = items.map((i) => i.cve_id).join() !== tickerItems.map((i) => i.cve_id).join();
  tickerItems = items;
  if (changed || tickerIndex >= items.length) tickerIndex = 0;
  showTickerItem(tickerIndex, false);
}

function showTickerItem(index, animate = true) {
  const card = document.getElementById("tickerCard");
  const dots = document.getElementById("tickerDots");
  if (!tickerItems.length) {
    card.innerHTML = `<div class="ticker-empty">${offlineOnly
      ? "No saved AI CVEs to show while Offline mode is on."
      : "No AI CVEs yet. Open Latest AI CVEs and select Update from NIST."}</div>`;
    dots.innerHTML = "";
    return;
  }
  tickerIndex = (index + tickerItems.length) % tickerItems.length;
  const f = tickerItems[tickerIndex];
  const isSaved = savedAiIds.has(f.cve_id);
  const tags = (f.tags || []).map((t) => esc(TAG_LABELS[t] || t)).join(", ");
  const fill = () => {
    card.innerHTML = `
      <div class="ticker-top">
        ${cveLinkHtml(f.cve_id)}
        ${f.is_kev ? `<span class="badge b-KEV">KEV</span>` : ""}
        <button class="row-btn ${isSaved ? "saved" : ""}" data-action="toggleSaveAiCve" data-cve="${esc(f.cve_id)}">${isSaved ? "Saved ✓" : "+ Save"}</button>
      </div>
      <div class="ticker-meta">
        <span>${severityHtml(f)}</span>
        <span>EPSS ${epssCellHtml(f)}</span>
        <span class="mono">${esc(f.published)}</span>
      </div>
      <p class="ticker-desc" title="${esc(f.description)}">${esc(f.description)}</p>
      ${tags ? `<div class="ticker-tags">${tags}</div>` : ""}
    `;
    dots.innerHTML = tickerItems.map((item, i) =>
      `<button type="button" class="ticker-dot ${i === tickerIndex ? "active" : ""}" data-action="tickerGo" data-arg="${i}" aria-label="Show ${esc(item.cve_id)}"></button>`
    ).join("");
    card.classList.remove("fading");
  };
  if (!animate) return fill();
  card.classList.add("fading");
  setTimeout(fill, 350);
}

setInterval(() => {
  const scannerOpen = document.getElementById("viewScanner").classList.contains("active");
  if (tickerPaused || document.hidden || !scannerOpen || tickerItems.length < 2) return;
  showTickerItem(tickerIndex + 1);
}, TICKER_MS);

// Checks for newer AI CVEs every 30 minutes. The server only contacts NIST when its
// copy is more than 12 hours old, so this doesn't use up requests.
setInterval(() => {
  if (!scanWindowId && !offlineOnly) loadAiFeed(false);
}, 30 * 60 * 1000);

function renderAiTable() {
  renderAiTicker();
  const tbody = document.getElementById("aiTableBody");
  const q = document.getElementById("aiSearchBox").value.trim().toLowerCase();
  const isSavedView = aiFilter === "SAVED";

  const source = isSavedView ? savedAiItems : visibleAiFeedItems();
  const filtered = source.filter((item) => {
    if (!isSavedView) {
      if (aiFilter === "CRITICAL_KEV" && !(item.is_kev || item.severity === "CRITICAL")) return false;
      if (!["ALL", "CRITICAL_KEV"].includes(aiFilter) && !(item.tags || []).includes(aiFilter)) return false;
    }
    if (q) {
      const hay = `${item.cve_id} ${item.cwe || ""} ${(item.tags || []).join(" ")} ${item.description} ${item.note || ""}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const totalPages = Math.max(1, Math.ceil(filtered.length / AI_PAGE_SIZE));
  if (aiPage > totalPages) aiPage = totalPages;
  if (aiPage < 1) aiPage = 1;

  const sorted = sortItems(filtered, aiSort, "newest");
  updateAiSortArrows();
  const start = (aiPage - 1) * AI_PAGE_SIZE;
  const pageRows = sorted.slice(start, start + AI_PAGE_SIZE);

  document.getElementById("aiPageInfo").textContent = filtered.length
    ? `Showing ${start + 1}–${start + pageRows.length} of ${filtered.length} (Page ${aiPage} / ${totalPages})`
    : "Showing 0 of 0";
  document.getElementById("aiPrevBtn").disabled = aiPage <= 1;
  document.getElementById("aiNextBtn").disabled = aiPage >= totalPages;

  if (!pageRows.length) {
    tbody.innerHTML = `<tr><td colspan="8" class="empty">${
      isSavedView
        ? "No saved AI CVEs yet. Select + Save on any CVE in the feed to keep it here."
        : "No AI CVEs match the current filter."
    }</td></tr>`;
    return;
  }

  tbody.innerHTML = pageRows.map((f) => {
    const isSaved = savedAiIds.has(f.cve_id);
    const tags = (f.tags || []).map((t) => esc(TAG_LABELS[t] || t)).join(", ");
    return `
      <tr class="row-compact ${isSavedView ? "open" : ""}">
        <td class="cell-id">${cveLinkHtml(f.cve_id)}</td>
        <td class="desc" data-action="toggleRow" title="Click to show the full description">
          <div class="desc-line">${esc(f.description)}</div>
          <div class="desc-more">
            ${isSavedView && f.component ? `<div class="found-in">Found in ${esc(f.component)}</div>` : ""}
            ${f.cwe ? `<span class="detail-k">Weakness</span> ${esc(f.cwe)}` : ""}
            ${isSavedView ? `
              <input type="text" class="note-input" value="${esc(f.note || "")}" maxlength="2000"
                placeholder="Add a note and press Enter"
                data-cve="${esc(f.cve_id)}" />
            ` : ""}
          </div>
        </td>
        <td class="cell-muted cell-tags">${tags}</td>
        <td class="cell-kev">${f.is_kev ? `<span class="badge b-KEV">KEV</span>` : ""}</td>
        <td class="cell-mono cell-muted">${esc(f.published)}</td>
        <td class="cell-num">${epssCellHtml(f)}</td>
        <td class="cell-num">${severityHtml(f)}</td>
        <td>
          <div class="row-actions">
            ${isSavedView
              ? `<button class="row-btn row-x" data-action="removeSavedAi" data-cve="${esc(f.cve_id)}" title="Remove from Saved" aria-label="Remove ${esc(f.cve_id)} from Saved">×</button>`
              : `<button class="row-btn ${isSaved ? "saved" : ""}" data-action="toggleSaveAiCve" data-cve="${esc(f.cve_id)}">${isSaved ? "Saved ✓" : "+ Save"}</button>
                 <button class="row-btn row-x" data-action="hideAiCve" data-cve="${esc(f.cve_id)}" title="Hide from feed" aria-label="Hide ${esc(f.cve_id)} from the feed">×</button>`
            }
          </div>
        </td>
      </tr>
    `;
  }).join("");
}

// ---------- Guide tab: CVE ID decoder ----------
function decodeCveId() {
  const raw = document.getElementById("cveDecodeInput").value.trim().toUpperCase();
  const line = document.getElementById("anatomyLine");
  const note = document.getElementById("decodeNote");
  const m = raw.match(/^(CVE)-(\d{4})-(\d{4,19})$/);

  if (!m) {
    line.innerHTML = `<div class="anatomy-item"><div class="anatomy-tok" style="color:var(--crit);">Invalid Format</div><div class="anatomy-cap">Expected CVE-YYYY-NNNN (4+ digits)</div></div>`;
    note.textContent = "Examples: CVE-2021-44228, CVE-2024-3094, CVE-2025-12345";
    return;
  }

  const [, prefix, year, seq] = m;
  document.getElementById("decodeNvdLink").href = `https://nvd.nist.gov/vuln/detail/${raw}`;
  document.getElementById("decodeOrgLink").href = `https://www.cve.org/CVERecord?id=${raw}`;

  line.innerHTML = `
    <div class="anatomy-item"><div class="anatomy-tok" style="color:var(--accent-text);">${prefix}</div><div class="anatomy-cap">Fixed Prefix (Common Vulnerabilities &amp; Exposures)</div></div>
    <div class="anatomy-item"><div class="anatomy-tok" style="color:var(--med);">${year}</div><div class="anatomy-cap">Year ID was reserved or published</div></div>
    <div class="anatomy-item"><div class="anatomy-tok">${seq}</div><div class="anatomy-cap">Unique ${seq.length}-digit sequence number (not severity)</div></div>
  `;
  note.textContent = `Valid CVE identifier from ${year}. Use NVD or CVE.org links above to inspect affected versions and patches.`;
}

// ---------- Settings dialog ----------
function openSettings() { document.getElementById("settingsModal").classList.add("open"); }
function closeSettings() { document.getElementById("settingsModal").classList.remove("open"); }

async function toggleGrades() {
  gradeLabels = document.getElementById("gradeToggle").checked;
  renderTable();
  renderAiTable();
  if (!(await savePreferences({ grade_labels: gradeLabels }))) toast("Grade Labels could not be saved");
}

// Themes are CSS blocks keyed on <html data-theme="...">; "default" uses the plain :root palette.
const THEMES = ["default", "dark", "pink", "blue", "violet", "amber", "cb-redgreen", "cb-blueyellow"];

function applyTheme(theme) {
  const name = THEMES.includes(theme) ? theme : "default";
  if (name === "default") document.documentElement.removeAttribute("data-theme");
  else document.documentElement.setAttribute("data-theme", name);
  document.getElementById("themeSelect").value = name;
}

async function saveTheme() {
  const theme = document.getElementById("themeSelect").value;
  applyTheme(theme);
  if (!(await savePreferences({ theme }))) toast("Theme could not be saved");
}

async function saveSettings() {
  const key = document.getElementById("apiKeyInput").value;
  const res = await api("/api/settings", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ nvd_api_key: key }),
  });
  if (!res.ok) {
    if (res.status !== 403) toast(errorText(await res.json().catch(() => ({})), "The key could not be saved"));
    return;
  }
  document.getElementById("apiKeyInput").value = "";
  closeSettings();
  await loadSettings();
  toast(key.trim() ? "NIST NVD API key updated" : "NIST NVD API key removed");
}

async function clearCache() {
  const res = await api("/api/cache/clear", { method: "POST" });
  if (res.ok) toast("Local cache cleared");
}

// ---------- Button wiring ----------

// Maps each data-action name in index.html to its handler. New buttons need an entry here.
const actions = {
  switchView: (el) => switchView(el.dataset.arg),
  sortAiByColumn: (el) => sortAiByColumn(el.dataset.arg),
  tickerGo: (el) => showTickerItem(Number(el.dataset.arg)),
  closeCveLookup: () => closeCveLookup(),
  lookupCve: () => lookupCve(),
  toggleRow: (el, e) => {
    if (e.target.closest("input, a, button") || window.getSelection().toString()) return;
    el.closest("tr").classList.toggle("open");
  },
  switchInputTab: (el) => switchInputTab(el.dataset.arg),
  toggleOffline: () => toggleOffline(),
  openSettings: () => openSettings(),
  closeSettings: () => closeSettings(),
  saveSettings: () => saveSettings(),
  clearCache: () => clearCache(),
  runScan: () => runScan(),
  setFilter: (el) => setFilter(el.dataset.arg, el),
  toggleLens: () => toggleLens(),
  toggleDiff: () => toggleDiff(),
  copyBountySummary: () => copyBountySummary(),
  exportReport: (el) => exportReport(el.dataset.arg),
  refreshAiFeed: () => loadAiFeed(true),
  exportSavedAiMd: () => exportSavedAiMd(),
  setAiFilter: (el) => setAiFilter(el.dataset.arg, el),
  changeAiPage: (el) => changeAiPage(Number(el.dataset.arg)),
  selectScan: (el) => openScanWindow(Number(el.dataset.id)),
  removeScan: (el) => removeScan(Number(el.dataset.id)),
  toggleDismiss: (el) => toggleDismiss(Number(el.dataset.id)),
  toggleSaveAiCve: (el) => toggleSaveAiCve(el.dataset.cve),
  toggleSaveFinding: (el) => toggleSaveFinding(el.dataset.cve),
  removeSavedAi: (el) => removeSavedAi(el.dataset.cve),
  hideAiCve: (el) => hideAiCve(el.dataset.cve),
  clearHiddenAi: () => clearHiddenAi(),
  clearSavedAi: () => clearSavedAi(),
  clearHistory: () => clearHistory(),
  clearSearch: (el) => clearSearch(el.dataset.arg),
};

// ---------- Confirm dialog ----------

// askChoice() opens the dialog and resolves with the clicked button's value (null on cancel).
let choiceResolve = null;

function askChoice({ title, message, choices }) {
  closeChoice(null);
  document.getElementById("confirmTitle").textContent = title;
  document.getElementById("confirmMessage").textContent = message;
  const box = document.getElementById("confirmButtons");
  box.replaceChildren(...choices.map((c) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = c.className;
    button.textContent = c.label;
    button.dataset.choice = c.value ?? "";
    return button;
  }));
  document.getElementById("confirmModal").classList.add("open");
  box.firstElementChild?.focus();
  return new Promise((resolve) => { choiceResolve = resolve; });
}

function closeChoice(value) {
  document.getElementById("confirmModal").classList.remove("open");
  if (choiceResolve) {
    const resolve = choiceResolve;
    choiceResolve = null;
    resolve(value);
  }
}

document.getElementById("confirmButtons").addEventListener("click", (e) => {
  const button = e.target.closest("button[data-choice]");
  if (button) closeChoice(button.dataset.choice || null);
});
document.getElementById("confirmModal").addEventListener("click", (e) => {
  if (e.target.id === "confirmModal") closeChoice(null);
});

// ---------- Search boxes ----------
function syncSearchClear(input) {
  const button = input.parentElement.querySelector(".search-clear");
  if (button) button.hidden = !input.value;
}

function clearSearch(inputId) {
  const input = document.getElementById(inputId);
  if (!input) return;
  input.value = "";
  input.dispatchEvent(new Event("input"));
  input.focus();
}

// ---------- Event listeners ----------
document.addEventListener("click", (e) => {
  const el = e.target.closest("[data-action]");
  if (!el || el.disabled) return;
  const handler = Object.hasOwn(actions, el.dataset.action) ? actions[el.dataset.action] : null;
  if (handler) handler(el, e);
});

document.addEventListener("change", (e) => {
  if (e.target.matches(".note-input[data-cve]")) saveAiNote(e.target.dataset.cve, e.target.value);
});

document.getElementById("searchBox").addEventListener("input", (e) => { syncSearchClear(e.target); renderTable(); });
document.getElementById("componentsText").addEventListener("input", (e) => syncSearchClear(e.target));
document.getElementById("aiSearchBox").addEventListener("input", (e) => { syncSearchClear(e.target); aiPage = 1; renderAiTable(); });
document.getElementById("cveDecodeInput").addEventListener("input", () => decodeCveId());
document.getElementById("aiSort").addEventListener("change", (e) => setAiSort(e.target.value));
const tickerBox = document.getElementById("aiTicker");
tickerBox.addEventListener("mouseenter", () => { tickerPaused = true; });
tickerBox.addEventListener("mouseleave", () => { tickerPaused = tickerBox.contains(document.activeElement); });
tickerBox.addEventListener("focusin", () => { tickerPaused = true; });
tickerBox.addEventListener("focusout", () => { tickerPaused = tickerBox.matches(":hover"); });
document.getElementById("findingSort").addEventListener("change", (e) => {
  findingSort = e.target.value;
  renderTable();
  savePreferences({ finding_sort: findingSort });
});
document.getElementById("gradeToggle").addEventListener("change", () => toggleGrades());
document.getElementById("themeSelect").addEventListener("change", () => saveTheme());

// Esc closes dialogs or clears search, / focuses search, Ctrl+Enter runs a scan.
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    if (document.getElementById("confirmModal").classList.contains("open")) {
      closeChoice(null);
      return;
    }
    closeSettings();
    if (["searchBox", "aiSearchBox"].includes(document.activeElement.id) && document.activeElement.value) {
      clearSearch(document.activeElement.id);
    }
  }
  if (document.getElementById("confirmModal").classList.contains("open")) return;
  if (e.key === "/" && !["INPUT", "TEXTAREA"].includes(document.activeElement.tagName)) {
    e.preventDefault();
    if (document.getElementById("viewAi").classList.contains("active")) {
      document.getElementById("aiSearchBox").focus();
    } else {
      switchView("scanner");
      document.getElementById("searchBox").focus();
    }
  }
  if ((e.ctrlKey || e.metaKey) && e.key === "Enter" && !scanWindowId && document.getElementById("viewScanner").classList.contains("active")) {
    runScan();
  }
});

// ---------- Startup ----------
// A "?scan=ID" address means this is a scan window: show just that scan and skip the AI feed.
const scanWindowId = (() => {
  const raw = new URLSearchParams(window.location.search).get("scan") || "";
  return /^[1-9]\d{0,9}$/.test(raw) ? Number(raw) : null;
})();

if (scanWindowId) {
  document.body.classList.add("scan-window");
  document.title = `MAI - Scan #${scanWindowId}`;
  document.getElementById("scanWindowLabel").textContent = `Scan #${scanWindowId}`;
  loadSettings();
  Promise.all([loadHistory(), loadSavedAiCves()]).then(() => selectScan(scanWindowId));
} else {
  loadSettings();
  loadHistory();
  loadSavedAiCves();
  loadHiddenAiCves();
  loadAiFeed(false);
  decodeCveId();
}

// Saves made in a scan window show up in the other windows when you switch back to them.
window.addEventListener("focus", () => loadSavedAiCves());
