// ==================== MAI DASHBOARD SCRIPT ====================
// Notes to self:
// - This file runs inside the MAI window (and in a normal browser if I open the address).
//   It draws the tables, reacts to clicks, and talks to the Python server in mai/server.py.
// - Every request to the server goes through api() below, which adds the session token.
// - Buttons don't use onclick="..." in the HTML. They have data-action="someName", and the
//   `actions` map near the bottom says which function each name runs. (Needed for the strict
//   security policy; see EVENT WIRING.)
// - Anything that came from the server or from NIST gets passed through esc() before it goes
//   into innerHTML, so CVE text can never turn into real HTML or scripts on the page.
// - Rough layout of this file: helpers -> sorting -> scanner -> scan history -> AI feed ->
//   CVE decoder -> settings -> button wiring -> dialogs -> keyboard shortcuts -> startup.

// Point the logo and tab icon at the right place. When MAI serves the page, images live under
// /static/. If I open index.html straight from disk (file://) to preview it, they're next to it.
const staticAssetBase = window.location.protocol === "file:" ? "" : "/static/";
document.querySelector(".katana-logo").src = `${staticAssetBase}katana.webp`;
document.querySelector('link[rel="icon"]').href = `${staticAssetBase}katana.webp`;

// ---------- What the page currently remembers ("state") ----------
// These variables hold what's on screen right now. They reset every time the window reloads;
// anything that must survive a restart is stored by the server instead.
// If I add a new one, I give it its starting value here so it's easy to find later.
let inputMode = "manual";      // which scanner tab is open: "manual" (type) or "file" (upload)
let scansCache = [];           // the Scan History list as last loaded from the server
let currentScan = null;        // the scan shown in the Scanner view (with all its findings)
let baselineCveSet = null;     // for "Diff vs Prev": component::CVE pairs found in the older scan
let sevFilter = "ALL";         // severity chip picked above the findings table
let focusedLens = false;       // "Focused Lens": only show KEV or CVSS 7+ findings
let diffActive = false;        // "Diff vs Prev" switched on?
let offlineOnly = false;       // "Offline Cache": never contact NIST, use saved lookups only
let hasApiKey = false;         // do I have an NVD API key saved? (changes the rate limit gauge)
let gradeLabels = false;       // show "GRADE 1" style labels instead of HIGH etc. (loaded in loadSettings())
let recentReqs = [];           // timestamps of recent live NIST calls, for the rate limit gauge

// AI tab state
let aiFeedItems = [];          // the AI feed as last loaded (hidden ones included)
let aiFeedMap = new Map();     // same feed, but looked up by CVE ID (used when saving a row)
let savedAiItems = [];         // my Saved watchlist, with notes
let savedAiIds = new Set();    // just the IDs of saved CVEs, for quick "is this saved?" checks
let hiddenAiIds = new Set();   // CVEs removed from the feed with ×; stored in MAI's database
let aiSort = "newest";         // AI feed / Saved sort order (saved as a preference)
let findingSort = "risk";      // Scanner findings sort order (saved as a preference)
let aiMeta = null;             // { updated_at, from_cache, epss_ok } of the last feed load
let aiFilter = "ALL";          // which chip is picked: ALL, CRITICAL_KEV, a tag like "MCP", or SAVED
let aiPage = 1;                // which page of the AI table I'm on
const AI_PAGE_SIZE = 50;       // rows per page in the AI table

// ---------- Small helpers used everywhere ----------

// esc() = "make this safe to put inside HTML". It swaps the 5 characters that mean something
// in HTML (& < > " ') for harmless codes, so text like "<script>" just shows up as text.
// I use it for every value from the server/NIST that goes into innerHTML or a quoted attribute.
// It is NOT enough for JavaScript code inside onclick="...", which is one reason I never put
// data there and use data-* attributes plus the listeners at the bottom instead.
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (m) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
}[m]));

// The server writes a fresh random token into <meta name="mai-session"> every time MAI starts.
// I read it once here and send it with every API call (see api() below). Other websites can't
// read this page, so they can't get the token, and the server ignores calls without it.
const SESSION_TOKEN = document.querySelector('meta[name="mai-session"]')?.content || "";

// My wrapper around fetch(): ALWAYS use api() to talk to the server, never fetch() directly,
// or the token is missing and the server answers 403. A 403 almost always means MAI was
// restarted while this window stayed open (new token), so I tell the user to reload.
async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  headers.set("X-MAI-Token", SESSION_TOKEN);
  const res = await fetch(path, { ...options, headers, credentials: "same-origin" });
  if (res.status === 403) toast("This MAI session has expired. Reload the MAI window.");
  return res;
}

// Turn a server error into one readable sentence for a toast or error box.
// My own errors arrive as { detail: "message" }. Validation errors (422) arrive as a list like
// { detail: [{ loc: [..., "field"], msg: "..." }] }, so I show the first one as "field: msg".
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

// What a real CVE ID looks like: CVE-, a 4-digit year, a dash, then 4 to 19 digits.
// This matches the same rule the server uses (CVE_ID_PATTERN in nvd_client.py).
const CVE_ID_RE = /^CVE-\d{4}-\d{4,19}$/;

// Build the clickable CVE link. The link is always made here from an ID that passed the
// check above, never copied from stored data, so it can only ever point at nvd.nist.gov.
// target="_blank" opens it in my normal browser; rel="noopener noreferrer" stops that page
// from reaching back into MAI or seeing where the click came from.
function cveLinkHtml(cveId) {
  const id = String(cveId ?? "");
  if (!CVE_ID_RE.test(id)) return esc(id);
  return `<a class="cve-link" href="https://nvd.nist.gov/vuln/detail/${id}" target="_blank" rel="noopener noreferrer">${id}</a>`;
}

// ==================== SORTING ====================
// Used by both "Sort" dropdowns (AI feed/Saved and Scanner findings).
// How JavaScript sorting works: .sort() calls a "compare" function with two items, a and b.
//   negative number -> a goes first, positive -> b goes first, 0 -> "tie, I don't care".
// Each sort also has a tie-breaker (written as `first || second`: if the first compare is a
// tie (0), the second one decides). Items with no date or no CVSS score always go last.

// Compare two pieces of text alphabetically.
function cmpText(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

// Compare two values, but anything empty (no date, no score) always goes to the end,
// whichever direction I'm sorting. direction: 1 = small-to-big, -1 = big-to-small.
// Works for numbers (scores) and for text like "2025-06-01" (dates sort fine as text).
function cmpMissingLast(a, b, direction) {
  const aMissing = a === null || a === undefined || a === "";
  const bMissing = b === null || b === undefined || b === "";
  if (aMissing || bMissing) return aMissing === bMissing ? 0 : aMissing ? 1 : -1;
  return direction * (typeof a === "number" && typeof b === "number" ? a - b : cmpText(String(a), String(b)));
}

// The CVSS score if there is one, otherwise null (so cmpMissingLast puts it last).
const scoreOf = (item) => (typeof item.score === "number" ? item.score : null);
// The EPSS score (0 to 1) if there is one, otherwise null. Only AI feed items have EPSS.
const epssOf = (item) => (typeof item.epss === "number" ? item.epss : null);

// Puts CISA KEV ("known to be exploited") items before everything else.
const kevFirst = (a, b) => Number(Boolean(b.is_kev)) - Number(Boolean(a.is_kev));

// One compare function per dropdown option. The keys must match the <option value="...">
// in index.html AND the allowed list (AiSort / FindingSort) in server.py.
//   risk       = KEV first, then highest score  (default for scan findings)
//   newest     = newest published first, then highest score
//   oldest     = oldest published first, then highest score
//   score_desc = highest CVSS first, then newest
//   score_asc  = lowest CVSS first, then newest
//   kev        = KEV first, then newest
//   epss       = most likely to be exploited first (EPSS), then newest (AI feed only)
//   component  = A-Z by component name, then highest score (scan findings only)
const SORTERS = {
  risk: (a, b) => kevFirst(a, b) || cmpMissingLast(scoreOf(a), scoreOf(b), -1),
  newest: (a, b) => cmpMissingLast(a.published, b.published, -1) || cmpMissingLast(scoreOf(a), scoreOf(b), -1),
  oldest: (a, b) => cmpMissingLast(a.published, b.published, 1) || cmpMissingLast(scoreOf(a), scoreOf(b), -1),
  score_desc: (a, b) => cmpMissingLast(scoreOf(a), scoreOf(b), -1) || cmpMissingLast(a.published, b.published, -1),
  score_asc: (a, b) => cmpMissingLast(scoreOf(a), scoreOf(b), 1) || cmpMissingLast(a.published, b.published, -1),
  kev: (a, b) => kevFirst(a, b) || cmpMissingLast(a.published, b.published, -1),
  epss: (a, b) => cmpMissingLast(epssOf(a), epssOf(b), -1) || cmpMissingLast(a.published, b.published, -1),
  component: (a, b) =>
    cmpText(String(a.component ?? "").toLowerCase(), String(b.component ?? "").toLowerCase()) ||
    cmpMissingLast(scoreOf(a), scoreOf(b), -1),
};

// Return a sorted COPY of the list (the [...items] copy means the original isn't touched).
// If the mode name is unknown, use the fallback. The final tie-breaker is the CVE ID, so the
// order is always the same for the same data, instead of rows jumping around between redraws.
function sortItems(items, mode, fallback = "newest") {
  const compare = SORTERS[mode] || SORTERS[fallback];
  return [...items].sort((a, b) => compare(a, b) || cmpText(String(a.cve_id), String(b.cve_id)));
}

// ---------- EPSS (exploit likelihood) display ----------
// EPSS = the chance (0 to 1) that a CVE gets exploited in the next 30 days, from FIRST.org.
// CVSS says how bad it would be; EPSS says how likely it is to actually happen.

// Show an EPSS score as a percentage. Most CVEs are well under 1%, so tiny ones read "<0.1%".
function epssText(value) {
  if (typeof value !== "number") return "–";
  return value < 0.001 ? "<0.1%" : `${(value * 100).toFixed(1)}%`;
}

// The small "EPSS 12.3%" line under the CVSS score in the AI table. Hovering shows what it
// means and how it ranks. 10% or more gets highlighted, because that's unusually high.
function epssHtml(item) {
  const epss = epssOf(item);
  if (epss === null) {
    return `<div class="epss" title="No EPSS score yet. FIRST.org usually scores new CVEs within a few days; Update from NIST fetches the latest.">EPSS –</div>`;
  }
  const rank = typeof item.epss_percentile === "number" ? Math.floor(item.epss_percentile * 100) : null;
  const tip = "Chance this CVE is exploited in the next 30 days (FIRST.org EPSS)." +
    (rank !== null ? ` More likely than ${rank}% of all CVEs.` : "");
  return `<div class="epss ${epss >= 0.1 ? "hot" : ""}" title="${esc(tip)}">EPSS ${esc(epssText(epss))}</div>`;
}

// Like esc(), but for Markdown (used by "Copy summary"). Squashes newlines into spaces and
// puts a backslash before special characters, so a CVE description can't sneak a link,
// image or HTML into a report I paste somewhere. Same idea as _md_text() in server.py.
const mdEscape = (s) => String(s ?? "").replace(/\s+/g, " ").replace(/([\\`*_{}\[\]()<>#+!|~])/g, "\\$1");

async function downloadFile(path, filename) {
  // Download a report from the server and hand it to the browser as a file.
  // A plain <a href> link can't send the token header, so instead: fetch it through api(),
  // turn the reply into a temporary in-memory "blob" URL, click a hidden link to save it,
  // then free the memory a few seconds later. (Downloads must be switched on in desktop.py.)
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

// The little message that pops up at the bottom for a couple of seconds.
// If a new one comes in before the old one fades, the timer restarts.
function toast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.remove("show"), 2400);
}

// ---------- Moving around the app ----------

function switchView(name) {
  // Show one main view (Scanner, AI, History, Guide) and highlight its sidebar button.
  // If I add or rename a view: add it to BOTH maps here and give the HTML matching IDs.
  const map = { scanner: "viewScanner", ai: "viewAi", history: "viewHistory", guide: "viewGuide" };
  const nav = { scanner: "navScanner", ai: "navAi", history: "navHistory", guide: "navGuide" };
  Object.entries(map).forEach(([k, id]) => document.getElementById(id).classList.toggle("active", k === name));
  Object.entries(nav).forEach(([k, id]) => document.getElementById(id).classList.toggle("active", k === name));
  if (name === "guide") decodeCveId();
}

// Switch the scanner between "type my stack" and "upload a file".
function switchInputTab(next) {
  inputMode = next;
  document.getElementById("tabManual").classList.toggle("active", next === "manual");
  document.getElementById("tabFile").classList.toggle("active", next === "file");
  document.getElementById("manualPane").style.display = next === "manual" ? "block" : "none";
  document.getElementById("filePane").style.display = next === "file" ? "block" : "none";
}

// Show (or, with an empty message, hide) the red error box above the scanner.
// textContent (not innerHTML) means the message is always shown as plain text.
function showError(msg) {
  const box = document.getElementById("errorBox");
  box.textContent = msg || "";
  box.style.display = msg ? "block" : "none";
}

// What to call a severity in the tables. Normally just CRITICAL / HIGH / ...; with the
// Grade Labels switch on in Settings, it uses the "grade" names instead.
function severityLabel(sev) {
  if (!gradeLabels) return sev;
  const map = { CRITICAL: "SPECIAL GRADE", HIGH: "GRADE 1", MEDIUM: "GRADE 2", LOW: "GRADE 3", UNKNOWN: "UNGRADED" };
  return map[sev] || sev;
}

function renderGauge() {
  // The little rate limit meter at the top. NIST allows 5 calls per 30 seconds without an
  // API key, or 50 with one. I remember when each live call happened (recentReqs), forget
  // the ones older than 30s, and draw how many "chambers" are used up.
  // This is only an estimate for me to look at; the real waiting happens in nvd_client.py.
  // To change the look or the numbers, this is the place.
  const now = Date.now();
  recentReqs = recentReqs.filter((t) => now - t < 30000);
  const maxSlots = hasApiKey ? 10 : 5;
  const maxReqs = hasApiKey ? 50 : 5;
  const remaining = Math.max(0, maxReqs - recentReqs.length);
  const spentSlots = hasApiKey
    ? Math.min(maxSlots, Math.ceil(recentReqs.length / 5))
    : Math.min(maxSlots, recentReqs.length);

  document.getElementById("chambers").innerHTML = Array.from({ length: maxSlots }, (_, i) => {
    if (offlineOnly) return `<span class="chamber offline"></span>`;
    const isSpent = i >= (maxSlots - spentSlots);
    return `<span class="chamber ${isSpent ? "spent" : ""}"></span>`;
  }).join("");

  document.getElementById("keyStatus").textContent = offlineOnly
    ? "OFFLINE CACHE"
    : `NVD ${remaining}/${maxReqs} · 30s`;
}
setInterval(renderGauge, 1500);   // redraw every 1.5s so used chambers "refill" over time

// ---------- Scanner toolbar switches ----------

// "Offline Cache" button: when ON, scans and the AI feed only use what's already saved on
// this computer and make zero internet calls.
function toggleOffline() {
  offlineOnly = !offlineOnly;
  const btn = document.getElementById("offlineBtn");
  btn.textContent = offlineOnly ? "Offline Cache: ON" : "Offline Cache: OFF";
  btn.classList.toggle("warn-on", offlineOnly);
  renderGauge();
  toast(offlineOnly ? "Offline cache mode ON — 0 outbound calls" : "Live NIST NVD calls enabled");
}

// "Focused Lens" button: hide the noise and only show findings that are KEV or CVSS 7+.
function toggleLens() {
  focusedLens = !focusedLens;
  const btn = document.getElementById("lensBtn");
  btn.textContent = focusedLens ? "Focused Lens: ON" : "Focused Lens: OFF";
  btn.classList.toggle("on", focusedLens);
  renderTable();
}

async function toggleDiff() {
  // "Diff vs Prev": only show findings that are NEW compared to an earlier scan.
  // The earlier scan ("baseline") is the most recent older scan with the same name, or if
  // there isn't one, simply the most recent older scan. A finding counts as "the same" when
  // both the component and the CVE ID match. Change those rules here if needed.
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
    btn.textContent = `Diff vs #${prev.id}: ON`;
  } else {
    baselineCveSet = null;
    btn.textContent = "Diff vs Prev";
  }
  renderTable();
}

// ---------- Settings & preferences ----------

// Ask the server for my settings and apply them: API key status, Grade Labels, sort choices.
// Called at startup and again after saving the API key.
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

  // Older versions of MAI kept Grade Labels in browser storage (localStorage), which the MAI
  // window forgets on close. If an old value is still there, copy it into the database once
  // and delete it, so nobody loses their choice after updating.
  const legacyGrades = localStorage.getItem("mai_grades");
  if (legacyGrades !== null) {
    localStorage.removeItem("mai_grades");
    if ((legacyGrades === "1") !== gradeLabels) {
      gradeLabels = legacyGrades === "1";
      await savePreferences({ grade_labels: gradeLabels });
    }
  }

  document.getElementById("gradeToggle").checked = gradeLabels;
  renderGauge();
  if (gradeLabels || sortChanged) {
    // The tables may already have been drawn with the default labels/order before the
    // settings arrived, so redraw them with the real choices.
    renderTable();
    if (aiFeedItems.length || savedAiItems.length) renderAiTable();
  }
}

// Save display preferences in MAI's database so they're still there next time.
// Send only what changed, e.g. savePreferences({ ai_sort: "oldest" }). Returns true if it worked.
async function savePreferences(prefs) {
  const res = await api("/api/settings/preferences", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(prefs),
  });
  return res.ok;
}

// ---------- Scan History ----------

// Load the list of saved scans and draw the Scan History table (each row has Open and ×).
// Also updates the count in the sidebar and greys out "Clear history" when there's nothing.
// Numbers go through Number() and text through esc(), so nothing from the database can
// turn into HTML.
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

  tbody.innerHTML = scans.map((s) => `
    <tr>
      <td style="font-family:var(--mono); color:var(--muted);">#${Number(s.id)}</td>
      <td style="font-weight:600;">${esc(s.target_name)}</td>
      <td style="color:var(--text-sec);">${esc(s.source_type)}</td>
      <td style="font-family:var(--mono);">${Number(s.component_count)}</td>
      <td style="font-family:var(--mono);">${Number(s.finding_count)}</td>
      <td style="font-family:var(--mono); color:var(--high);">${Number(s.critical_count) + Number(s.high_count)}</td>
      <td style="font-family:var(--mono); color:var(--crit);">${Number(s.kev_count)}</td>
      <td style="font-family:var(--mono); color:var(--muted);">${esc(s.created_at)}</td>
      <td>
        <div class="row-actions">
          <button class="row-btn" data-action="selectScan" data-id="${Number(s.id)}">Open</button>
          <button class="row-btn row-x" data-action="removeScan" data-id="${Number(s.id)}" title="Delete scan #${Number(s.id)}" aria-label="Delete scan #${Number(s.id)}">×</button>
        </div>
      </td>
    </tr>
  `).join("");
}

// "Open" in Scan History: load that scan's findings and jump to the Scanner view.
// Diff mode is switched off first, because it was comparing against the old scan.
async function selectScan(id) {
  diffActive = false;
  baselineCveSet = null;
  document.getElementById("diffBtn").classList.remove("on");
  document.getElementById("diffBtn").textContent = "Diff vs Prev";

  const res = await api(`/api/scans/${id}`);
  if (!res.ok) return;
  currentScan = await res.json();
  renderScan();
  switchView("scanner");
}

// × on one Scan History row. No "are you sure?" for a single scan to keep it quick.
// If that scan is the one currently on screen, clear the Scanner view too.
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

// "Clear history": delete every saved scan, after asking first (this one can't be undone).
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

// ---------- Running a scan & showing results ----------

async function runScan() {
  // The big Scan button (or Ctrl+Enter). Sends either the typed list or the chosen file to
  // the server, then shows the results. The button is disabled and the spinner shown while
  // it runs, and re-enabled in `finally` whether it worked or not.
  // To add another way of scanning: add its HTML, a tab in switchInputTab(), and a branch here.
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
      if (!file) throw new Error("Choose a requirements.txt, package.json, or go.mod file.");
      // Quick check here so I don't upload a big file just to be told no. The server checks too.
      if (file.size > 1_000_000) throw new Error("Dependency files must be 1 MB or smaller.");
      // Files go up as a form ("multipart"), not JSON. Don't set Content-Type myself here:
      // the browser fills it in (with the boundary it needs) when the body is FormData.
      const fd = new FormData();
      fd.append("target_name", targetName);
      fd.append("offline_only", String(offlineOnly));
      fd.append("file", file);
      res = await api("/api/scan/file", { method: "POST", body: fd });
    }

    // .catch(() => ({})) = if the reply isn't JSON for some reason, carry on with an empty object.
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(errorText(data, "Scan failed."));
    // The server says how many lookups really went to NIST; count them in the gauge.
    for (let i = 0; i < (data.live_requests || 0); i++) recentReqs.push(Date.now());
    renderGauge();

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
  // Draw the top part of the results: the 4 number cards, the coloured severity bar, and
  // which buttons are usable. Then call renderTable() for the rows themselves.
  // Dismissed findings are not counted in the cards.
  const exportMd = document.getElementById("exportMdBtn");
  const exportCsv = document.getElementById("exportCsvBtn");
  const copyBtn = document.getElementById("copyBountyBtn");
  const diffBtn = document.getElementById("diffBtn");

  // No scan open: reset everything to zero and disable the buttons that need a scan.
  if (!currentScan) {
    document.getElementById("kpiComp").textContent = "0";
    document.getElementById("kpiTotal").textContent = "0";
    document.getElementById("kpiCritHigh").textContent = "0";
    document.getElementById("kpiKev").textContent = "0";
    document.getElementById("sevBar").innerHTML = "";
    exportMd.disabled = exportCsv.disabled = copyBtn.disabled = diffBtn.disabled = true;
    renderTable();
    return;
  }

  const active = currentScan.findings.filter((f) => !f.dismissed);
  exportMd.disabled = exportCsv.disabled = copyBtn.disabled = false;
  diffBtn.disabled = !scansCache.some((s) => s.id < currentScan.id);   // needs an older scan to compare with

  document.getElementById("kpiComp").textContent = currentScan.component_count;
  document.getElementById("kpiTotal").textContent = active.length;
  document.getElementById("kpiCritHigh").textContent =
    active.filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH").length;
  document.getElementById("kpiKev").textContent = active.filter((f) => f.is_kev).length;

  // Severity bar: each colour's width is its share of the active findings.
  // (`|| 1` avoids dividing by zero when there are no findings.)
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  active.forEach((f) => { if (counts[f.severity] !== undefined) counts[f.severity]++; });
  const total = active.length || 1;
  const colors = { CRITICAL: "#b53348", HIGH: "#d1722e", MEDIUM: "#b89b5e", LOW: "#54a0b5" };
  document.getElementById("sevBar").innerHTML = Object.entries(counts)
    .map(([k, v]) => `<div style="width:${(v / total) * 100}%; background:${colors[k]};"></div>`)
    .join("");

  renderTable();
}

// A severity chip above the findings (ALL, CRITICAL, HIGH, ..., KEV): highlight it and redraw.
function setFilter(val, el) {
  sevFilter = val;
  el.parentElement.querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
  el.classList.add("active");
  renderTable();
}

// Dismiss / Restore button on a finding. The server flips it and tells me the new state;
// I update my copy so I don't have to reload the whole scan.
async function toggleDismiss(findingId) {
  const res = await api(`/api/findings/${findingId}/dismiss`, { method: "PATCH" });
  if (!res.ok) return;
  const { dismissed } = await res.json();
  const target = currentScan.findings.find((f) => f.id === findingId);
  if (target) target.dismissed = dismissed;
  renderScan();
  toast(dismissed ? "Finding dismissed (excluded from exports)" : "Finding restored");
}

function renderTable() {
  // Draw the findings table rows. First keep only the rows that pass every active filter
  // (Focused Lens, Diff, severity chip, search box), then sort, then build the HTML.
  // To add a filter or a column, this is the place (and the <thead> in index.html).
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

  // Dismissed findings always sink to the bottom; the rest follow the chosen sort.
  const active = sortItems(rows.filter((f) => !f.dismissed), findingSort, "risk");
  const dismissed = sortItems(rows.filter((f) => f.dismissed), findingSort, "risk");

  tbody.innerHTML = [...active, ...dismissed].map((f) => `
    <tr class="${f.dismissed ? "dismissed" : ""}">
      <td style="font-family:var(--mono);">${esc(f.component)}</td>
      <td>
        ${cveLinkHtml(f.cve_id)}
        ${diffActive ? `<span class="badge b-NEW">NEW</span>` : ""}
        ${f.is_kev ? `<br><span class="badge b-KEV">CISA KEV</span>` : ""}
        ${f.cwe ? `<br><span class="badge b-TAG">${esc(f.cwe)}</span>` : ""}
      </td>
      <td><span class="badge b-${esc(f.severity)}">${esc(severityLabel(f.severity))}</span></td>
      <td style="font-family:var(--mono);">${esc(f.score ?? "-")} <span style="color:var(--muted); font-size:0.7rem;">v${esc(f.cvss_version)}</span></td>
      <td style="font-family:var(--mono); color:var(--muted);">${esc(f.published)}</td>
      <td class="desc">${esc(f.description)}${f.cisa_action ? `<div style="color:var(--crit); margin-top:4px; font-size:0.75rem;">CISA Action: ${esc(f.cisa_action)}</div>` : ""}</td>
      <td><button class="row-btn" data-action="toggleDismiss" data-id="${Number(f.id)}">${f.dismissed ? "Restore" : "Dismiss"}</button></td>
    </tr>
  `).join("");
}

// "Copy summary": put a short Markdown list of the top 20 active findings on the clipboard,
// handy for pasting into a ticket or chat. Same safety rules as the exports: text is escaped,
// links only built from valid CVE IDs, and backticks swapped so `component` can't break out.
async function copyBountySummary() {
  if (!currentScan) return;
  const active = currentScan.findings.filter((f) => !f.dismissed);
  const lines = [
    `### Vulnerability Audit — ${mdEscape(currentScan.target_name)}`,
    `- **Date:** ${mdEscape(currentScan.created_at)}`,
    `- **Components:** ${Number(currentScan.component_count)} | **Active CVEs:** ${active.length}`,
    "",
    ...active.slice(0, 20).map((f) => {
      const id = CVE_ID_RE.test(f.cve_id) ? f.cve_id : mdEscape(f.cve_id);
      const link = CVE_ID_RE.test(f.cve_id) ? ` — [NVD](https://nvd.nist.gov/vuln/detail/${f.cve_id})` : "";
      const component = String(f.component ?? "").replace(/\s+/g, " ").replace(/`/g, "'");
      return `- **${id}** (${mdEscape(f.severity)}${f.score ? `, CVSS ${Number(f.score)}` : ""}${f.is_kev ? ", CISA KEV" : ""}) on \`${component}\`${link}`;
    }),
  ];
  await navigator.clipboard.writeText(lines.join("\n"));
  toast("Copied Markdown summary");
}

// "Export MD" / "Export CSV" for the scan on screen. Only those two formats are allowed.
async function exportReport(fmt) {
  if (!currentScan || !["md", "csv"].includes(fmt)) return;
  const id = Number(currentScan.id);
  await downloadFile(`/api/scans/${id}/export/${fmt}`, `mai-scan-${id}.${fmt}`);
}

// ==================== LATEST AI CVES & SAVED TAB ====================
// Three lists live here (all stored by the server, so they survive restarts):
//   feed   = newest AI-related CVEs from NIST, with EPSS scores (aiFeedItems)
//   saved  = my watchlist with notes (savedAiItems)
//   hidden = feed rows I removed with × (hiddenAiIds); "Clear hidden" brings them back
// The SAVED chip switches the table from the feed to my watchlist.

// Load my watchlist, update the "SAVED (n)" chip, and redraw.
async function loadSavedAiCves() {
  const res = await api("/api/ai-cves/saved");
  if (!res.ok) return;
  const data = await res.json();
  savedAiItems = data.items || [];
  savedAiIds = new Set(savedAiItems.map((x) => x.cve_id));
  document.getElementById("aiSavedTabBtn").textContent = `SAVED (${savedAiItems.length})`;
  updateAiControls();
  renderAiTable();
}

// Load the list of CVE IDs I've hidden from the feed.
async function loadHiddenAiCves() {
  const res = await api("/api/ai-cves/hidden");
  if (!res.ok) return;
  const data = await res.json();
  hiddenAiIds = new Set(data.ids || []);
  updateAiMeta();
  updateAiControls();
  if (aiFeedItems.length) renderAiTable();
}

// The feed minus anything I removed with ×.
function visibleAiFeedItems() {
  return aiFeedItems.filter((item) => !hiddenAiIds.has(item.cve_id));
}

// How many of the CURRENT feed rows are hidden. (Hidden IDs that have since dropped out of
// the feed don't count, so the number matches what "Clear hidden" would bring back.)
function hiddenInFeedCount() {
  return aiFeedItems.length - visibleAiFeedItems().length;
}

// The status line above the AI table ("N newest AI CVEs · ... · Updated ...") and the sidebar count.
function updateAiMeta() {
  if (!aiMeta) return;
  const visible = visibleAiFeedItems().length;
  const hidden = hiddenInFeedCount();
  document.getElementById("navAiCount").textContent = visible;
  // epss_ok is false only when a live refresh couldn't reach FIRST.org (scores show as "–").
  document.getElementById("aiMetaStatus").textContent =
    `${visible} newest AI CVEs (last 115 days)${hidden ? ` · ${hidden} hidden` : ""} · Updated ${aiMeta.updated_at}` +
    (aiMeta.from_cache ? " · Cached" : " · Live NIST NVD") +
    (aiMeta.epss_ok === false ? " · EPSS unavailable" : "");
}

// Show only the buttons that make sense for what's on screen:
//   Saved view -> "Export Saved MD" and "Clear all saved" (greyed out if the list is empty)
//   feed views -> "Clear hidden (n)", but only when I've actually hidden something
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
  // Load the AI feed from the server.
  //   forceRefresh = false -> use the copy saved on this computer if there is one (startup)
  //   forceRefresh = true  -> "Update from NIST": ask NIST for the newest CVEs right now
  // With Offline Cache ON, the server never goes online, whatever forceRefresh says.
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

    // Keep the list, plus a Map of the same items by CVE ID for quick lookups when saving.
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

// An AI chip (ALL, CRITICAL/KEV, MCP, ..., SAVED): highlight it, go back to page 1, redraw.
function setAiFilter(val, el) {
  aiFilter = val;
  aiPage = 1;
  document.querySelectorAll(".ai-chip").forEach((c) => c.classList.remove("active"));
  el.classList.add("active");
  updateAiControls();
  renderAiTable();
}

// Prev / Next page buttons (delta is -1 or +1). renderAiTable() keeps the page in range.
function changeAiPage(delta) {
  aiPage += delta;
  renderAiTable();
}

// The note I wrote on a saved CVE, or "" if there's none (used to decide whether to warn).
function savedNote(cveId) {
  const item = savedAiItems.find((x) => x.cve_id === cveId);
  return (item && item.note) || "";
}

// Just the server call to remove one saved CVE. The functions below decide when to ask first.
// encodeURIComponent keeps the ID safe inside the URL (it's already validated, this is extra care).
async function deleteSavedAiCve(cveId) {
  const res = await api(`/api/ai-cves/saved/${encodeURIComponent(cveId)}`, { method: "DELETE" });
  return res.ok;
}

// × in the Saved view (and clicking "Saved ✓" in the feed to un-save).
// It only asks "are you sure?" if I wrote a note, because that's the part I'd lose.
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

// × in the AI feed: hide this CVE from the feed (it stays hidden after refreshes).
// If it's also in my Saved watchlist, ask what to do with three choices:
//   Cancel / "Hide, keep saved" / "Hide and remove from Saved"
// Not saved? Then there's nothing to lose, so it hides straight away without asking.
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
  toast(alsoUnsave ? `Hid ${cveId} and removed it from Saved` : `Hid ${cveId} · Clear hidden brings it back`);
}

// "Clear hidden": un-hide everything and show it in the feed again.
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

// "Clear all saved": empty the whole watchlist (notes too), after asking first.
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

// "+ Save" / "Saved ✓" button on a feed row. Not saved yet -> send that row to the server.
// Already saved -> treat it as removing it (which may ask first if there's a note).
// A 403 already showed the "session expired" toast inside api(), so I don't show a second one.
async function toggleSaveAiCve(cveId) {
  if (!CVE_ID_RE.test(cveId)) return;
  if (savedAiIds.has(cveId)) {
    await removeSavedAi(cveId);
    return;
  } else {
    const item = aiFeedMap.get(cveId);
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

// Save the note typed on a saved CVE. Runs when the note box loses focus or I press Enter
// (the "change" listener near the bottom). On success, update my copy so it stays in sync.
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

// "Export Saved MD": download my watchlist (with notes) as a Markdown file.
async function exportSavedAiMd() {
  await downloadFile("/api/ai-cves/saved/export/md", "mai-saved-ai-cves.md");
}

function renderAiTable() {
  // Draw the AI table. Steps: pick the list (feed minus hidden, or Saved), apply the chip
  // filter and the search box, keep the page number in range, sort, cut out one page, draw.
  // In the Saved view each row gets a note box and a ×; in the feed, "+ Save" and a ×.
  // To change filters, columns or rows per page, edit here (and AI_PAGE_SIZE at the top).
  const tbody = document.getElementById("aiTableBody");
  const q = document.getElementById("aiSearchBox").value.trim().toLowerCase();
  const isSavedView = aiFilter === "SAVED";

  const source = isSavedView ? savedAiItems : visibleAiFeedItems();
  const filtered = source.filter((item) => {
    // Chips only apply to the feed; in the Saved view everything I saved is shown.
    if (!isSavedView) {
      if (aiFilter === "CRITICAL_KEV" && !(item.is_kev || item.severity === "CRITICAL")) return false;
      if (!["ALL", "CRITICAL_KEV"].includes(aiFilter) && !(item.tags || []).includes(aiFilter)) return false;
    }
    // Search looks at the ID, CWE, tags, description and (in Saved) my note.
    if (q) {
      const hay = `${item.cve_id} ${item.cwe || ""} ${(item.tags || []).join(" ")} ${item.description} ${item.note || ""}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const totalPages = Math.max(1, Math.ceil(filtered.length / AI_PAGE_SIZE));
  if (aiPage > totalPages) aiPage = totalPages;
  if (aiPage < 1) aiPage = 1;

  // Sort the whole filtered list first, then cut out the current page, so paging follows the sort.
  const sorted = sortItems(filtered, aiSort, "newest");
  const start = (aiPage - 1) * AI_PAGE_SIZE;
  const pageRows = sorted.slice(start, start + AI_PAGE_SIZE);

  document.getElementById("aiPageInfo").textContent = filtered.length
    ? `Showing ${start + 1}–${start + pageRows.length} of ${filtered.length} (Page ${aiPage} / ${totalPages})`
    : "Showing 0 of 0";
  document.getElementById("aiPrevBtn").disabled = aiPage <= 1;
  document.getElementById("aiNextBtn").disabled = aiPage >= totalPages;

  if (!pageRows.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty">${
      isSavedView
        ? "No saved AI CVEs yet. Click + SAVE on any CVE in the feed to keep it here."
        : "No AI CVEs match the current filter."
    }</td></tr>`;
    return;
  }

  tbody.innerHTML = pageRows.map((f) => {
    const isSaved = savedAiIds.has(f.cve_id);
    const tagHtml = (f.tags || []).map((t) => `<span class="badge b-TAG">${esc(t)}</span>`).join("");
    return `
      <tr>
        <td>
          ${cveLinkHtml(f.cve_id)}
          ${f.is_kev ? `<br><span class="badge b-KEV">CISA KEV</span>` : ""}
          ${f.cwe ? `<br><span class="badge b-TAG">${esc(f.cwe)}</span>` : ""}
          <div style="margin-top:3px;">${tagHtml}</div>
        </td>
        <td><span class="badge b-${esc(f.severity)}">${esc(severityLabel(f.severity))}</span></td>
        <td style="font-family:var(--mono);">${esc(f.score ?? "-")} <span style="color:var(--muted); font-size:0.7rem;">v${esc(f.cvss_version)}</span>${epssHtml(f)}</td>
        <td style="font-family:var(--mono); color:var(--muted);">${esc(f.published)}</td>
        <td class="desc">
          ${esc(f.description)}
          ${isSavedView ? `
            <input type="text" class="note-input" value="${esc(f.note || "")}" maxlength="2000"
              placeholder="Add personal triage note and press Enter…"
              data-cve="${esc(f.cve_id)}" />
          ` : ""}
        </td>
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

// ==================== CVE ID DECODER ====================
// The Guide view's "what does this CVE ID mean?" box. It splits an ID like CVE-2024-3094 into
// its three parts and explains each, plus links to NVD and CVE.org. Runs as I type.
function decodeCveId() {
  // The pattern matches CVE_ID_RE above but with ( ) groups to pull out each part.
  // If the official format ever changes, update it here and in CVE_ID_RE.
  const raw = document.getElementById("cveDecodeInput").value.trim().toUpperCase();
  const line = document.getElementById("anatomyLine");
  const note = document.getElementById("decodeNote");
  const m = raw.match(/^(CVE)-(\d{4})-(\d{4,19})$/);

  if (!m) {
    line.innerHTML = `<div class="anatomy-item"><div class="anatomy-tok" style="color:var(--crit);">Invalid Format</div><div class="anatomy-cap">Expected CVE-YYYY-NNNN (4+ digits)</div></div>`;
    note.textContent = "Examples: CVE-2021-44228, CVE-2024-3094, CVE-2025-12345";
    return;
  }

  // m[0] is the whole match; the leading comma skips it and takes the three parts.
  // These are only letters/digits (the pattern guarantees it), so they're safe to put in HTML.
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

// ==================== SETTINGS WINDOW ====================
// Open/close the Settings pop-up (adding/removing the "open" class shows/hides it via CSS).
function openSettings() { document.getElementById("settingsModal").classList.add("open"); }
function closeSettings() { document.getElementById("settingsModal").classList.remove("open"); }

async function toggleGrades() {
  // Grade Labels switch in Settings. Redraw straight away, then save the choice.
  // It's saved in MAI's encrypted database (see /api/settings/preferences) rather than the
  // browser, because the MAI window forgets browser storage every time it closes.
  gradeLabels = document.getElementById("gradeToggle").checked;
  renderTable();
  renderAiTable();
  if (!(await savePreferences({ grade_labels: gradeLabels }))) toast("Grade Labels could not be saved");
}

async function saveSettings() {
  // "Save Key" in Settings. Sends the NVD API key (an empty box removes the saved key).
  // The server stores it in Windows Credential Manager. Afterwards I clear the box so the key
  // isn't left sitting on screen, close Settings, and reload settings to update the gauge.
  // If I change what Settings saves, update this and POST /api/settings in server.py together.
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

// "Clear Cache" in Settings: forget saved NIST lookups (scans and saved CVEs are kept).
async function clearCache() {
  const res = await api("/api/cache/clear", { method: "POST" });
  if (res.ok) toast("Local cache cleared");
}

// ==================== EVENT WIRING ====================
// How clicks work in MAI: buttons in the HTML look like
//   <button data-action="clearHistory">  or  <button data-action="selectScan" data-id="7">
// One click listener (further down) finds the nearest element with data-action and runs the
// matching function from this map, passing it the element so it can read data-arg / data-id /
// data-cve.
// Why not onclick="..."? The server's security policy blocks inline scripts, so that even if
// some CVE text ever slipped HTML into the page, it couldn't run code.
// To add a button: give it data-action="myThing" in the HTML and add myThing here.
const actions = {
  switchView: (el) => switchView(el.dataset.arg),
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
  selectScan: (el) => selectScan(Number(el.dataset.id)),
  removeScan: (el) => removeScan(Number(el.dataset.id)),
  toggleDismiss: (el) => toggleDismiss(Number(el.dataset.id)),
  toggleSaveAiCve: (el) => toggleSaveAiCve(el.dataset.cve),
  removeSavedAi: (el) => removeSavedAi(el.dataset.cve),
  hideAiCve: (el) => hideAiCve(el.dataset.cve),
  clearHiddenAi: () => clearHiddenAi(),
  clearSavedAi: () => clearSavedAi(),
  clearHistory: () => clearHistory(),
  clearSearch: (el) => clearSearch(el.dataset.arg),
};

// ==================== CONFIRM DIALOG ====================
// MAI's own "are you sure?" pop-up (nicer than the browser's confirm(), and it can have more
// than two buttons). Use it like:
//   const choice = await askChoice({ title, message, choices: [{ label, value, className }, ...] });
// It waits until I click something and gives back that button's value, or null for Cancel,
// Escape, or a click outside the box. Text is set with textContent, so it's never read as HTML.
// choiceResolve holds the "answer" function of the dialog that's currently open.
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
  box.firstElementChild?.focus(); // Cancel is first, so Enter never deletes by accident
  return new Promise((resolve) => { choiceResolve = resolve; });
}

// Close the dialog and hand back the answer (only once, then forget the waiting function).
function closeChoice(value) {
  document.getElementById("confirmModal").classList.remove("open");
  if (choiceResolve) {
    const resolve = choiceResolve;
    choiceResolve = null;
    resolve(value);
  }
}

// Clicking one of the dialog's buttons answers with that button's value.
document.getElementById("confirmButtons").addEventListener("click", (e) => {
  const button = e.target.closest("button[data-choice]");
  if (button) closeChoice(button.dataset.choice || null);
});
// Clicking the dark area around the box counts as Cancel.
document.getElementById("confirmModal").addEventListener("click", (e) => {
  if (e.target.id === "confirmModal") closeChoice(null);
});

// ==================== SEARCH CLEAR (×) ====================
// Show the little × inside a search box only when there's something typed in it.
function syncSearchClear(input) {
  const button = input.parentElement.querySelector(".search-clear");
  if (button) button.hidden = !input.value;
}

// × in a search box (or Escape): empty it and redraw. Sending a fake "input" event makes the
// usual listener run, so the table and the × update exactly as if I'd deleted the text myself.
function clearSearch(inputId) {
  const input = document.getElementById(inputId);
  if (!input) return;
  input.value = "";
  input.dispatchEvent(new Event("input"));
  input.focus();
}

// ---------- Listeners: connect the page to the functions above ----------

// The one click listener for every data-action button (see EVENT WIRING above).
// closest() finds the button even if I clicked on text inside it. Disabled buttons do nothing.
// Object.hasOwn makes sure only names really in the `actions` map can run.
document.addEventListener("click", (e) => {
  const el = e.target.closest("[data-action]");
  if (!el || el.disabled) return;
  const handler = Object.hasOwn(actions, el.dataset.action) ? actions[el.dataset.action] : null;
  if (handler) handler(el, e);
});

// Note boxes are re-created on every redraw, so I listen on the whole page instead of on each
// box. "change" fires when I press Enter or click away after editing.
document.addEventListener("change", (e) => {
  if (e.target.matches(".note-input[data-cve]")) saveAiNote(e.target.dataset.cve, e.target.value);
});

// Search boxes redraw as I type. The AI search jumps back to page 1 so results aren't hidden.
document.getElementById("searchBox").addEventListener("input", (e) => { syncSearchClear(e.target); renderTable(); });
document.getElementById("aiSearchBox").addEventListener("input", (e) => { syncSearchClear(e.target); aiPage = 1; renderAiTable(); });
document.getElementById("cveDecodeInput").addEventListener("input", () => decodeCveId());
// Sort dropdowns: redraw right away and remember the choice for next time.
document.getElementById("aiSort").addEventListener("change", (e) => {
  aiSort = e.target.value;
  aiPage = 1;
  renderAiTable();
  savePreferences({ ai_sort: aiSort });
});
document.getElementById("findingSort").addEventListener("change", (e) => {
  findingSort = e.target.value;
  renderTable();
  savePreferences({ finding_sort: findingSort });
});
document.getElementById("gradeToggle").addEventListener("change", () => toggleGrades());

document.addEventListener("keydown", (e) => {
  // Keyboard shortcuts:
  //   Escape       -> close the confirm dialog if open (counts as Cancel); otherwise close
  //                   Settings and clear the search box I'm typing in
  //   /            -> jump to the search box (AI search on the AI tab, else findings search)
  //   Ctrl+Enter   -> run the scan (only on the Scanner view)
  // While the confirm dialog is open, the other shortcuts are ignored.
  if (e.key === "Escape") {
    if (document.getElementById("confirmModal").classList.contains("open")) {
      closeChoice(null);
      return;
    }
    closeSettings();
    // Escape inside a search box clears it, same as clicking its ×.
    if (["searchBox", "aiSearchBox"].includes(document.activeElement.id) && document.activeElement.value) {
      clearSearch(document.activeElement.id);
    }
  }
  if (document.getElementById("confirmModal").classList.contains("open")) return;
  // Ignore "/" while typing in a box, otherwise I could never type a "/" anywhere.
  if (e.key === "/" && !["INPUT", "TEXTAREA"].includes(document.activeElement.tagName)) {
    e.preventDefault();
    if (document.getElementById("viewAi").classList.contains("active")) {
      document.getElementById("aiSearchBox").focus();
    } else {
      switchView("scanner");
      document.getElementById("searchBox").focus();
    }
  }
  if ((e.ctrlKey || e.metaKey) && e.key === "Enter" && document.getElementById("viewScanner").classList.contains("active")) {
    runScan();
  }
});

// ==================== STARTUP ====================
// Everything that loads when the window opens. They run at the same time; each one redraws
// its own part when its answer arrives. loadAiFeed(false) shows the copy of the feed saved on
// this computer (if any) instead of calling NIST; "Update from NIST" fetches fresh.
loadSettings();
loadHistory();
loadSavedAiCves();
loadHiddenAiCves();
loadAiFeed(false);
decodeCveId();
