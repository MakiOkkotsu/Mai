# NIST NVD client: component lookups for scans and the Latest AI CVEs feed.
# Results are cached in the database (mai/db.py) to stay within NVD's rate limits.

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

CVE_ID_PATTERN = r"^CVE-\d{4}-\d{4,19}$"
CVE_ID_RE = re.compile(CVE_ID_PATTERN)
KNOWN_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"}

AI_FEED_PER_KEYWORD = 200


def is_valid_cve_id(value: object) -> bool:
    return isinstance(value, str) and CVE_ID_RE.fullmatch(value) is not None


def nvd_detail_url(cve_id: str) -> str:
    return f"{NVD_DETAIL_URL}{cve_id}" if is_valid_cve_id(cve_id) else ""

# Used to keep only AI-related results from the broad "MCP" and "AI" keyword searches.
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
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


# Uses the newest CVSS version available, preferring NIST's Primary score.
def _extract_cvss(metrics: dict) -> tuple[float | None, str, str]:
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
        primary = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        cvss = primary.get("cvssData", {})
        raw_score = cvss.get("baseScore")
        score = float(raw_score) if isinstance(raw_score, (int, float)) and 0 <= raw_score <= 10 else None
        severity = str(
            cvss.get("baseSeverity") or primary.get("baseSeverity") or _score_to_severity(score)
        ).upper()
        if severity not in KNOWN_SEVERITIES:
            severity = _score_to_severity(score)
        return score, severity, version
    return None, "UNKNOWN", "-"


def _extract_cwe(weaknesses: list[dict]) -> str:
    for w in weaknesses or []:
        for d in w.get("description", []):
            val = d.get("value", "")
            if val.startswith("CWE-"):
                return val
    return ""


# Flattens one NVD record into the dict shape used by the rest of MAI.
# Returns None if the CVE ID doesn't look valid.
def _parse_cve_record(cve: dict, component: str = "") -> dict | None:
    cve_id = cve.get("id", "")
    if not is_valid_cve_id(cve_id):
        return None
    score, severity, cvss_ver = _extract_cvss(cve.get("metrics", {}))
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
        "is_kev": "cisaExploitAdd" in cve,
        "published": (cve.get("published") or "")[:10],
        "description": desc,
        "cisa_action": cve.get("cisaRequiredAction", ""),
        "url": nvd_detail_url(cve_id),
    }


# These tags drive the filter chips on the AI tab.
def _classify_ai_tags(description: str) -> list[str]:
    low = description.lower()
    tags: list[str] = []
    if any(k in low for k in ("model context protocol", "mcp server", "mcp-", " mcp ")):
        tags.append("MCP")
    if any(k in low for k in ("llm", "large language", "prompt injection", "agent", "langchain", "dify", "flowise", "open-webui", "open webui", "copilot", "chatbot")):
        tags.append("LLM / AGENTS")
    if any(k in low for k in ("ollama", "vllm", "triton", "onnx", "pytorch", "tensorflow", "keras", "gguf", "llama.cpp", "comfyui", "mlflow", "ray ", "inference", "huggingface", "hugging face")):
        tags.append("INFERENCE")
    if not tags:
        tags.append("AI / ML")
    return tags


# On 403/429 (rate limited) waits once and retries before raising.
async def _nvd_get_json(client: httpx.AsyncClient, url: str, api_key: str) -> dict:
    headers = {"User-Agent": "MAI-Vulnerability-Scanner/1.2"}
    if api_key:
        headers["apiKey"] = api_key

    for attempt in range(2):
        resp = await client.get(url, headers=headers)
        if resp.status_code in (403, 429) and attempt == 0:
            await asyncio.sleep(6.5)
            continue
        resp.raise_for_status()
        return resp.json()
    return {}


# Returns (findings, from_cache). The pause after a live call keeps us under NVD's
# limit: 5 requests per 30s without an API key, 50 with one.
async def query_component_cves(
    client: httpx.AsyncClient,
    component: str,
    api_key: str = "",
    offline_only: bool = False,
    max_results: int = 25,
) -> tuple[list[dict], bool]:
    cached = get_cached_cves(component)
    if cached is not None:
        return cached, True

    if offline_only:
        return [], True

    qs = urlencode({"keywordSearch": component, "resultsPerPage": max_results})
    url = f"{NVD_API_URL}?{qs}&noRejected"
    data = await _nvd_get_json(client, url, api_key)

    parsed = [
        record
        for item in data.get("vulnerabilities", [])
        if (record := _parse_cve_record(item.get("cve", {}), component)) is not None
    ]
    set_cached_cves(component, parsed)
    await asyncio.sleep(0.7 if api_key else 6.2)
    return parsed, False


# Quick lookup of one CVE by ID for the header search box. Returns (record, from_cache);
# record is None when NIST has no such CVE. Checks the lookup cache and the AI feed first,
# and in offline mode never contacts NIST.
async def lookup_cve(
    client: httpx.AsyncClient,
    cve_id: str,
    api_key: str = "",
    offline_only: bool = False,
) -> tuple[dict | None, bool]:
    if not is_valid_cve_id(cve_id):
        return None, True
    cache_key = f"cve-id:{cve_id}"
    cached = get_cached_cves(cache_key)
    if cached is not None:
        return (cached[0] if cached else None), True

    feed = get_cached_ai_feed(allow_stale=True) or {}
    for item in feed.get("items", []):
        if isinstance(item, dict) and item.get("cve_id") == cve_id:
            return dict(item), True

    if offline_only:
        return None, True

    url = f"{NVD_API_URL}?{urlencode({'cveId': cve_id})}"
    data = await _nvd_get_json(client, url, api_key)
    record = next(
        (
            parsed
            for item in data.get("vulnerabilities", [])
            if (parsed := _parse_cve_record(item.get("cve", {}))) is not None
        ),
        None,
    )
    if record is not None:
        await add_epss_scores(client, [record])
    set_cached_cves(cache_key, [record] if record else [])
    return record, False


# Builds the AI feed from keyword searches over the last 115 days. NVD lists results
# oldest first, so when there's more than one page we fetch the last page for the newest.
async def fetch_latest_ai_cves(
    client: httpx.AsyncClient,
    api_key: str = "",
    force_refresh: bool = False,
    offline_only: bool = False,
) -> dict:
    if not force_refresh:
        cached = get_cached_ai_feed(allow_stale=offline_only)
        if cached is not None:
            return {**cached, "live_requests": 0}

    if offline_only:
        stale = get_cached_ai_feed(allow_stale=True)
        if stale:
            return {**stale, "live_requests": 0}
        return {"items": [], "updated_at": "Offline (no cache)", "from_cache": True, "live_requests": 0}

    now = datetime.now(timezone.utc)
    start = now - timedelta(days=115)
    pub_start = start.strftime("%Y-%m-%dT%H:%M:%S.000")
    pub_end = now.strftime("%Y-%m-%dT%H:%M:%S.000")

    # (keyword, strict_filter): broad keywords also need an AI_TERMS match in the description.
    queries = [
        ("LLM", False),
        ("MCP", True),
        ("AI", True),
    ]

    dedup: dict[str, dict] = {}
    live_requests = 0
    pause = 0.7 if api_key else 6.2

    def page_url(keyword: str, start_index: int) -> str:
        qs = urlencode({
            "keywordSearch": keyword,
            "pubStartDate": pub_start,
            "pubEndDate": pub_end,
            "resultsPerPage": AI_FEED_PER_KEYWORD,
            "startIndex": start_index,
        })
        return f"{NVD_API_URL}?{qs}&noRejected"

    for idx, (kw, strict_filter) in enumerate(queries):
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

        if idx < len(queries) - 1:
            await asyncio.sleep(pause)

    items = sorted(
        dedup.values(),
        key=lambda x: (x["published"], x["is_kev"], x["score"] or -1.0),
        reverse=True,
    )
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
