"""Everything that talks to NIST's National Vulnerability Database (NVD).

Note to self, the two jobs in here:
  1. query_component_cves(): look up CVEs for one component from a scan ("flask 2.0").
  2. fetch_latest_ai_cves(): build the Latest AI CVEs feed (newest AI-related CVEs).
Both check the local cache first, so MAI doesn't ask NIST the same question over and over.

"Latest", not "trending": the feed is simply the most recently PUBLISHED AI CVEs. To see
which ones are actually likely to be attacked, the feed also gets an EPSS score for each
CVE (see epss_client.py), and the dashboard can sort by it.

NIST's rate limit: about 5 requests per 30 seconds without an API key, 50 with one.
That's why there are little sleeps (pauses) between requests below.
NVD API docs: https://nvd.nist.gov/developers/vulnerabilities
"""

import asyncio
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

import httpx

from mai.db import (
    get_cached_ai_feed,
    get_cached_cves,
    set_cached_ai_feed,
    set_cached_cves,
)
from mai.epss_client import add_epss_scores

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_DETAIL_URL = "https://nvd.nist.gov/vuln/detail/"

# A real CVE ID looks like CVE-2024-12345 (year, then 4 or more digits).
# Security note: every CVE ID MAI stores, links to, or accepts from the dashboard must
# match this pattern. That stops odd text (like script code) sneaking in disguised as an ID.
CVE_ID_PATTERN = r"^CVE-\d{4}-\d{4,19}$"
CVE_ID_RE = re.compile(CVE_ID_PATTERN)
KNOWN_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"}

# How many of the newest matches the AI feed reads for each search word (LLM, MCP, AI).
# Bigger = more CVEs in the feed, but bigger downloads from NIST.
AI_FEED_PER_KEYWORD = 200


def is_valid_cve_id(value: object) -> bool:
    """True only for a properly shaped CVE ID string."""
    return isinstance(value, str) and CVE_ID_RE.fullmatch(value) is not None


def nvd_detail_url(cve_id: str) -> str:
    """Build the link to a CVE's NVD page.

    Security note: links are always rebuilt from the checked ID, never taken from stored or
    submitted data. That way a link can only ever point to nvd.nist.gov.
    Returns "" if the ID looks wrong.
    """
    return f"{NVD_DETAIL_URL}{cve_id}" if is_valid_cve_id(cve_id) else ""

# Words that make a CVE count as "AI-related" for the MCP and AI searches.
# (Plain "AI" or "MCP" matches lots of unrelated stuff, so results must also mention one of
# these.) The spaces in "ray " and "mcp " are on purpose: they avoid matching words like
# "array" or "mcpe". Add or remove words here to widen or narrow the feed.
AI_TERMS = (
    "llm", "large language model", "langchain", "langgraph", "llamaindex",
    "ollama", "vllm", "litellm", "open-webui", "open webui", "comfyui",
    "hugging face", "huggingface", "transformers", "pytorch", "tensorflow",
    "onnx", "triton", "ray ", "mlflow", "gradio", "streamlit", "dify",
    "flowise", "n8n", "autogpt", "crewai", "model context protocol", "mcp ",
    "mcp-", "prompt injection", "agentic", "ai agent", "copilot", "chromadb",
    "qdrant", "milvus", "weaviate", "deepseed", "deepspeed", "keras", "gguf",
    "llama.cpp", "chatbot", "artificial intelligence", "machine learning",
)


def _score_to_severity(score: float | None) -> str:
    """Turn a CVSS number (0-10) into a word. These are the standard CVSS cut-offs."""
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _extract_cvss(metrics: dict) -> tuple[float | None, str, str]:
    """Pick the best CVSS score NVD gave us. Returns (score, severity word, CVSS version)."""
    # NVD can include several CVSS versions for one CVE. Newest version wins, in this order.
    priority = [
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ]
    for key, version in priority:
        entries = metrics.get(key)
        if not entries:
            continue
        # Prefer NIST's own ("Primary") score over scores from other organisations.
        primary = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        cvss = primary.get("cvssData", {})
        raw_score = cvss.get("baseScore")
        # Only accept a real number between 0 and 10; anything else counts as "no score".
        score = float(raw_score) if isinstance(raw_score, (int, float)) and 0 <= raw_score <= 10 else None
        severity = str(
            cvss.get("baseSeverity") or primary.get("baseSeverity") or _score_to_severity(score)
        ).upper()
        # If NVD sent a severity word I don't recognise, work it out from the score instead.
        if severity not in KNOWN_SEVERITIES:
            severity = _score_to_severity(score)
        return score, severity, version
    return None, "UNKNOWN", "-"


def _extract_cwe(weaknesses: list[dict]) -> str:
    """Return the first CWE (weakness type, e.g. CWE-79 = XSS) listed, or "" if none."""
    for w in weaknesses or []:
        for d in w.get("description", []):
            val = d.get("value", "")
            # NVD also uses placeholders like "NVD-CWE-noinfo"; only real "CWE-..." IDs count.
            if val.startswith("CWE-"):
                return val
    return ""


def _parse_cve_record(cve: dict, component: str = "") -> dict | None:
    """Turn one raw NVD record into the simple dictionary the rest of MAI uses.

    If I add or rename a field here, I also need to update: the findings table in db.py,
    the dashboard tables in app.js, and the exports in server.py.
    Records without a proper CVE ID are skipped (return None) so they never reach links or
    exports.
    """
    cve_id = cve.get("id", "")
    if not is_valid_cve_id(cve_id):
        return None
    score, severity, cvss_ver = _extract_cvss(cve.get("metrics", {}))
    # Use the English description; fall back to a placeholder if there isn't one.
    desc = next(
        (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"),
        "No description available.",
    )
    return {
        "component": component,
        "cve_id": cve_id,
        "severity": severity,
        "score": score,
        "cvss_version": cvss_ver,
        "cwe": _extract_cwe(cve.get("weaknesses", [])),
        # NVD only includes "cisaExploitAdd" when CISA lists the CVE as actively exploited (KEV).
        "is_kev": "cisaExploitAdd" in cve,
        "published": (cve.get("published") or "")[:10],  # keep just the YYYY-MM-DD part
        "description": desc,
        "cisa_action": cve.get("cisaRequiredAction", ""),
        "url": nvd_detail_url(cve_id),
    }


def _classify_ai_tags(description: str) -> list[str]:
    """Give an AI CVE one or more tags (used by the filter chips in the AI tab)."""
    low = description.lower()
    tags: list[str] = []
    if any(k in low for k in ("model context protocol", "mcp server", "mcp-", " mcp ")):
        tags.append("MCP")
    if any(k in low for k in ("llm", "large language", "prompt injection", "agent", "langchain", "dify", "flowise", "open-webui", "open webui", "copilot", "chatbot")):
        tags.append("LLM / AGENTS")
    if any(k in low for k in ("ollama", "vllm", "triton", "onnx", "pytorch", "tensorflow", "keras", "gguf", "llama.cpp", "comfyui", "mlflow", "ray ", "inference", "huggingface", "hugging face")):
        tags.append("INFERENCE")
    # Nothing more specific matched: give it the general tag.
    if not tags:
        tags.append("AI / ML")
    return tags


async def _nvd_get_json(client: httpx.AsyncClient, url: str, api_key: str) -> dict:
    """Make one request to NVD and return the JSON. Every NVD request goes through here.

    Note to self: the API key goes in a header, never in the URL, so it can't end up in
    error messages or logs that print URLs.
    """
    headers = {"User-Agent": "MAI-Vulnerability-Scanner/1.2"}
    if api_key:
        headers["apiKey"] = api_key

    # NIST answers 403 or 429 when we've hit the rate limit. Wait a bit, then try once more.
    for attempt in range(2):
        resp = await client.get(url, headers=headers)
        if resp.status_code in (403, 429) and attempt == 0:
            await asyncio.sleep(6.5)
            continue
        resp.raise_for_status()  # turns any other error status into an exception
        return resp.json()
    return {}


async def query_component_cves(
    client: httpx.AsyncClient,
    component: str,
    api_key: str = "",
    offline_only: bool = False,
    max_results: int = 25,
) -> tuple[list[dict], bool]:
    """Find CVEs for one component. Returns (list of CVEs, came_from_cache)."""
    # 1. Cached in the last 24 hours? Use that, no network needed.
    cached = get_cached_cves(component)
    if cached is not None:
        return cached, True

    # 2. Offline Cache mode is on and there's nothing cached: return nothing, don't go online.
    if offline_only:
        return [], True

    # 3. Ask NVD. "noRejected" leaves out CVEs that were withdrawn.
    qs = urlencode({"keywordSearch": component, "resultsPerPage": max_results})
    url = f"{NVD_API_URL}?{qs}&noRejected"
    data = await _nvd_get_json(client, url, api_key)

    # Parse every record, dropping any that came back as None (bad CVE ID).
    # (The := "walrus" operator saves the result so I don't parse each record twice.)
    parsed = [
        record
        for item in data.get("vulnerabilities", [])
        if (record := _parse_cve_record(item.get("cve", {}), component)) is not None
    ]
    set_cached_cves(component, parsed)
    # Pause before the next component's lookup to stay under NIST's rate limit.
    await asyncio.sleep(0.7 if api_key else 6.2)
    return parsed, False


async def fetch_latest_ai_cves(
    client: httpx.AsyncClient,
    api_key: str = "",
    force_refresh: bool = False,
    offline_only: bool = False,
) -> dict:
    """Build the AI feed: the newest AI-related CVEs from the last 115 days, with EPSS scores.

    force_refresh=True is the "Update from NIST" button (skip the cache).
    offline_only=True is Offline Cache mode (never go online, even if the cache is old).
    That also means no EPSS request: Offline Cache never contacts FIRST.org either.
    """
    # Use the cached feed if it's less than 12 hours old (in offline mode, any age is fine).
    if not force_refresh:
        cached = get_cached_ai_feed(allow_stale=offline_only)
        if cached is not None:
            return {**cached, "live_requests": 0}

    if offline_only:
        stale = get_cached_ai_feed(allow_stale=True)
        if stale:
            return {**stale, "live_requests": 0}
        return {"items": [], "updated_at": "Offline (no cache)", "from_cache": True, "live_requests": 0}

    # NVD only allows a date range of up to 120 days, so 115 keeps a little safety margin.
    now = datetime.now(timezone.utc)
    start = now - timedelta(days=115)
    pub_start = start.strftime("%Y-%m-%dT%H:%M:%S.000")
    pub_end = now.strftime("%Y-%m-%dT%H:%M:%S.000")

    # The searches that make up the feed: (search word, strict filter?).
    # Strict = the description must also contain one of AI_TERMS, because "MCP" and "AI"
    # on their own match lots of non-AI CVEs. "LLM" is specific enough without it.
    queries = [
        ("LLM", False),
        ("MCP", True),
        ("AI", True),
    ]

    dedup: dict[str, dict] = {}  # keyed by CVE ID, so a CVE found by two searches appears once
    live_requests = 0            # sent back so the dashboard's quota gauge stays accurate
    pause = 0.7 if api_key else 6.2  # gap between requests, keeps us under NIST's limit

    def page_url(keyword: str, start_index: int) -> str:
        # startIndex = which result to start from (0 = the first, i.e. oldest).
        qs = urlencode({
            "keywordSearch": keyword,
            "pubStartDate": pub_start,
            "pubEndDate": pub_end,
            "resultsPerPage": AI_FEED_PER_KEYWORD,
            "startIndex": start_index,
        })
        return f"{NVD_API_URL}?{qs}&noRejected"

    for idx, (kw, strict_filter) in enumerate(queries):
        # Important gotcha: NVD lists results OLDEST first. Reading only the first page used
        # to give me CVEs from months ago. So: ask once to learn the total, and if there are
        # more results than one page, jump to the last page (where the newest ones are).
        data = await _nvd_get_json(client, page_url(kw, 0), api_key)
        live_requests += 1
        total = int(data.get("totalResults") or 0)
        if total > AI_FEED_PER_KEYWORD:
            await asyncio.sleep(pause)
            data = await _nvd_get_json(client, page_url(kw, total - AI_FEED_PER_KEYWORD), api_key)
            live_requests += 1

        for entry in data.get("vulnerabilities", []):
            rec = _parse_cve_record(entry.get("cve", {}))
            if rec is None:
                continue
            desc_low = rec["description"].lower()
            if strict_filter and not any(t in desc_low for t in AI_TERMS):
                continue
            rec["tags"] = _classify_ai_tags(rec["description"])
            dedup[rec["cve_id"]] = rec

        # Pause between searches (not after the last one).
        if idx < len(queries) - 1:
            await asyncio.sleep(pause)

    # Newest first; ties broken by KEV, then CVSS score. (The dashboard can re-sort this.)
    items = sorted(
        dedup.values(),
        key=lambda x: (x["published"], x["is_kev"], x["score"] or -1.0),
        reverse=True,
    )
    # Add exploit likelihood (EPSS) scores from FIRST.org before caching, so the cached feed
    # keeps them too. If FIRST.org can't be reached, the scores stay empty and I carry on.
    # (These requests go to FIRST.org, not NIST, so they don't count toward live_requests.)
    epss_ok = await add_epss_scores(client, items)

    updated_at = now.strftime("%Y-%m-%d %H:%M UTC")
    set_cached_ai_feed(items, updated_at)

    return {
        "items": items,
        "updated_at": updated_at,
        "from_cache": False,
        "live_requests": live_requests,
        "epss_ok": epss_ok,
    }
