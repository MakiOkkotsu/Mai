# FastAPI backend for the MAI dashboard. It only answers on localhost, and every /api/ call
# must carry the session token that serve_dashboard injects into index.html.

import csv
import io
import re
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Literal, get_args

import httpx
from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi import Path as PathParam
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from mai.db import (
    clear_cache,
    clear_hidden_ai_cves,
    clear_saved_ai_cves,
    clear_scans,
    delete_saved_ai_cve,
    delete_scan,
    get_cached_ai_feed,
    get_scan_detail,
    get_setting,
    hide_ai_cve,
    init_db,
    list_hidden_ai_cves,
    list_saved_ai_cves,
    list_scans,
    save_ai_cve,
    save_scan,
    set_setting,
    toggle_dismiss_finding,
    update_ai_cve_note,
)
from mai.nvd_client import (
    CVE_ID_PATTERN,
    KNOWN_SEVERITIES,
    fetch_latest_ai_cves,
    is_valid_cve_id,
    lookup_cve,
    nvd_detail_url,
    query_component_cves,
)
from mai.parsers import parse_manual_text, parse_uploaded_file


# Works both from source and from the PyInstaller build, which unpacks to sys._MEIPASS.
def resource_path(relative: str) -> Path:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    return base / relative


ALLOWED_HOSTS = ["127.0.0.1", "localhost"]

# New token on every launch, so a page from an old session can't call the API.
SESSION_TOKEN = secrets.token_urlsafe(32)
SESSION_TOKEN_HEADER = "X-MAI-Token"
SESSION_TOKEN_PLACEHOLDER = "__MAI_SESSION_TOKEN__"
TOKEN_EXEMPT_PATHS = {"/api/health"}

# Size limits for requests, uploads and scans.
MAX_UPLOAD_BYTES = 5_000_000
MAX_REQUEST_BYTES = 6_000_000
MAX_COMPONENTS_TEXT = 20_000
MAX_TARGET_NAME = 120
MAX_NOTE_LENGTH = 2_000
MAX_SCAN_COMPONENTS = 40

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; "
        "form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
}

ALLOWED_CVSS_VERSIONS = {"4.0", "3.1", "3.0", "2.0", "-"}
ALLOWED_AI_TAGS = {"MCP", "LLM / AGENTS", "INFERENCE", "AI / ML"}


# The database has to be ready before any route can run.
init_db()
app = FastAPI(
    title="MAI Vulnerability Scanner",
    version="1.3.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
app.mount("/static", StaticFiles(directory=str(resource_path("static"))), name="static")


def _forbidden(detail: str) -> JSONResponse:
    return JSONResponse({"detail": detail}, status_code=403)


def _origin_is_local(request: Request) -> bool:
    origin = request.headers.get("origin")
    if origin is not None and origin != f"http://{request.headers.get('host', '')}":
        return False
    return request.headers.get("sec-fetch-site", "same-origin") in {"same-origin", "none"}


def _token_is_valid(request: Request) -> bool:
    supplied = request.headers.get(SESSION_TOKEN_HEADER, "")
    return bool(supplied) and secrets.compare_digest(
        supplied.encode("utf-8"), SESSION_TOKEN.encode("utf-8")
    )


# Rejects /api/ calls from other origins or without the session token, and adds the
# security headers to every response.
@app.middleware("http")
async def local_request_guard(request: Request, call_next):
    path = request.url.path
    if path.startswith("/api/") and path not in TOKEN_EXEMPT_PATHS:
        if not _origin_is_local(request):
            response = _forbidden("Requests from other websites are not allowed.")
        elif not _token_is_valid(request):
            response = _forbidden("This MAI session has expired. Reload the MAI window.")
        else:
            length = request.headers.get("content-length")
            if length is not None and (not length.isdigit() or int(length) > MAX_REQUEST_BYTES):
                response = JSONResponse({"detail": "The request is too large."}, status_code=413)
            else:
                response = await call_next(request)
    else:
        response = await call_next(request)

    for name, value in SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    return response


app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)


# --- Request models: everything from the page is validated here ---
CveIdPath = Annotated[str, PathParam(pattern=CVE_ID_PATTERN, max_length=24)]


class ManualScanRequest(BaseModel):
    target_name: str = Field("Manual Audit", max_length=MAX_TARGET_NAME)
    components_text: str = Field(..., max_length=MAX_COMPONENTS_TEXT)
    offline_only: bool = False


class SettingsRequest(BaseModel):
    nvd_api_key: str = Field("", max_length=128)

    @field_validator("nvd_api_key")
    @classmethod
    def _check_key(cls, value: str) -> str:
        value = value.strip()
        if value and not re.fullmatch(r"[A-Za-z0-9-]{8,128}", value):
            raise ValueError("An NVD API key contains only letters, numbers, and dashes.")
        return value


# Must match the sort options in index.html and SORTERS in app.js.
AiSort = Literal["newest", "oldest", "score_desc", "score_asc", "kev", "epss", "epss_asc", "id_desc", "id_asc"]
FindingSort = Literal["risk", "newest", "oldest", "score_desc", "score_asc", "component"]
DEFAULT_AI_SORT = "newest"
DEFAULT_FINDING_SORT = "risk"

# Must match the theme options in index.html and THEMES in app.js.
Theme = Literal["default", "dark", "pink", "blue", "violet", "amber", "cb-redgreen", "cb-blueyellow"]
DEFAULT_THEME = "default"


class PreferencesRequest(BaseModel):
    grade_labels: bool | None = None
    ai_sort: AiSort | None = None
    finding_sort: FindingSort | None = None
    theme: Theme | None = None


class SaveAiCveRequest(BaseModel):
    cve_id: str = Field(..., pattern=CVE_ID_PATTERN, max_length=24)
    severity: str = Field("UNKNOWN", max_length=16)
    score: float | None = Field(None, ge=0, le=10)
    epss: float | None = Field(None, ge=0, le=1)
    epss_percentile: float | None = Field(None, ge=0, le=1)
    cvss_version: str = Field("-", max_length=8)
    cwe: str = Field("", max_length=32)
    is_kev: bool = False
    published: str = Field("", max_length=10)
    description: str = Field("", max_length=20_000)
    cisa_action: str = Field("", max_length=4_000)
    tags: list[str] = Field(default_factory=list, max_length=10)
    component: str = Field("", max_length=200)

    @field_validator("severity")
    @classmethod
    def _check_severity(cls, value: str) -> str:
        value = value.upper()
        return value if value in KNOWN_SEVERITIES else "UNKNOWN"

    @field_validator("cvss_version")
    @classmethod
    def _check_cvss_version(cls, value: str) -> str:
        return value if value in ALLOWED_CVSS_VERSIONS else "-"

    @field_validator("cwe")
    @classmethod
    def _check_cwe(cls, value: str) -> str:
        return value if re.fullmatch(r"CWE-\d{1,7}", value) else ""

    @field_validator("published")
    @classmethod
    def _check_published(cls, value: str) -> str:
        return value if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value) else ""

    @field_validator("tags")
    @classmethod
    def _check_tags(cls, value: list[str]) -> list[str]:
        return [tag for tag in value if tag in ALLOWED_AI_TAGS]

    # Set when a CVE is saved from a scan finding, e.g. "httpx 0.29.0".
    @field_validator("component")
    @classmethod
    def _check_component(cls, value: str) -> str:
        return "".join(ch for ch in value if ch.isprintable()).strip()


class HideAiCveRequest(BaseModel):
    cve_id: str = Field(..., pattern=CVE_ID_PATTERN, max_length=24)


class NoteUpdateRequest(BaseModel):
    note: str = Field("", max_length=MAX_NOTE_LENGTH)


# --- Export helpers ---

# Cells starting with these get a ' so spreadsheet apps don't run them as formulas.
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()<>#+!|~])")


def _csv_cell(value) -> str:
    if value is None:
        return ""
    text = str(value)
    return "'" + text if text.startswith(_CSV_FORMULA_PREFIXES) else text


# Escapes Markdown so CVE text can't add links or formatting to exported reports.
def _md_text(value) -> str:
    text = " ".join(str(value or "").split())
    return _MD_SPECIAL.sub(r"\\\1", text)


def _md_code(value) -> str:
    text = " ".join(str(value or "").split())
    return text.replace("`", "'").replace("|", "\\|")


def _md_cve_link(cve_id: str) -> str:
    url = nvd_detail_url(cve_id)
    return f"[{cve_id}]({url})" if url else _md_text(cve_id)


def _clean_display_name(value: str, fallback: str) -> str:
    cleaned = "".join(ch for ch in value if ch.isprintable()).strip()
    return cleaned[:MAX_TARGET_NAME] or fallback


def _nvd_error_message(exc: httpx.HTTPError) -> str:
    if isinstance(exc, httpx.HTTPStatusError):
        return f"NIST NVD returned HTTP {exc.response.status_code}."
    if isinstance(exc, httpx.TimeoutException):
        return "The request to NIST NVD timed out."
    return "MAI could not reach NIST NVD. Check your internet connection."


# --- Routes ---
@app.get("/api/health")
def health():
    return {"status": "ok", "app": "MAI"}


@app.get("/")
def serve_dashboard():
    index_file = resource_path("static/index.html")
    if not index_file.exists():
        raise HTTPException(status_code=404, detail="Dashboard UI not found")
    html = index_file.read_text(encoding="utf-8").replace(SESSION_TOKEN_PLACEHOLDER, SESSION_TOKEN)
    return HTMLResponse(html, headers={"Cache-Control": "no-store"})


@app.get("/app.js")
def serve_dashboard_script():
    return FileResponse(resource_path("static/app.js"), media_type="text/javascript")


# Only the last 4 characters of the API key are ever sent to the page.
@app.get("/api/settings")
def read_settings():
    key = get_setting("nvd_api_key", "")
    masked = ("••••" + key[-4:]) if len(key) > 8 else ("••••" if key else "")
    return {
        "has_api_key": bool(key),
        "masked_key": masked,
        "grade_labels": get_setting("grade_labels", "0") == "1",
        "ai_sort": _stored_choice("ai_sort", AiSort, DEFAULT_AI_SORT),
        "finding_sort": _stored_choice("finding_sort", FindingSort, DEFAULT_FINDING_SORT),
        "theme": _stored_choice("theme", Theme, DEFAULT_THEME),
    }


def _stored_choice(key: str, allowed, default: str) -> str:
    value = get_setting(key, default)
    return value if value in get_args(allowed) else default


@app.post("/api/settings")
def update_settings(payload: SettingsRequest):
    set_setting("nvd_api_key", payload.nvd_api_key)
    return {"saved": True, "has_api_key": bool(payload.nvd_api_key)}


@app.post("/api/settings/preferences")
def update_preferences(payload: PreferencesRequest):
    if payload.grade_labels is not None:
        set_setting("grade_labels", "1" if payload.grade_labels else "0")
    if payload.ai_sort is not None:
        set_setting("ai_sort", payload.ai_sort)
    if payload.finding_sort is not None:
        set_setting("finding_sort", payload.finding_sort)
    if payload.theme is not None:
        set_setting("theme", payload.theme)
    return {"saved": True}


@app.post("/api/cache/clear")
def wipe_cache():
    clear_cache()
    return {"cleared": True}


@app.get("/api/scans")
def api_list_scans():
    return {"scans": list_scans()}


@app.get("/api/scans/{scan_id}")
def api_get_scan(scan_id: int):
    detail = get_scan_detail(scan_id)
    if not detail:
        raise HTTPException(status_code=404, detail="Scan not found")
    return detail


@app.delete("/api/scans")
def api_clear_scans():
    return {"deleted": clear_scans()}


@app.delete("/api/scans/{scan_id}")
def api_delete_scan(scan_id: int):
    delete_scan(scan_id)
    return {"deleted": True}


@app.patch("/api/findings/{finding_id}/dismiss")
def api_dismiss_finding(finding_id: int):
    state = toggle_dismiss_finding(finding_id)
    if state is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return {"id": finding_id, "dismissed": state}


# Shared by both scan routes: looks up each component (up to MAX_SCAN_COMPONENTS),
# drops duplicate component/CVE pairs, saves the scan and returns it.
async def _execute_scan(
    target_name: str,
    source_type: str,
    components: list[str],
    offline_only: bool = False,
) -> dict:
    if not components:
        raise HTTPException(status_code=400, detail="No valid components found to scan.")

    api_key = get_setting("nvd_api_key", "")
    capped = components[:MAX_SCAN_COMPONENTS]
    all_findings: list[dict] = []
    seen_pairs: set[tuple[str, str]] = set()
    live_requests = 0
    skipped = len(components) - len(capped)

    async with httpx.AsyncClient(timeout=25.0) as client:
        for comp in capped:
            try:
                results, from_cache = await query_component_cves(
                    client, comp, api_key=api_key, offline_only=offline_only
                )
            except httpx.HTTPError as exc:
                raise HTTPException(
                    status_code=502,
                    detail=f"Lookup for '{comp[:80]}' failed: {_nvd_error_message(exc)}",
                ) from exc

            if not from_cache:
                live_requests += 1

            for item in results:
                pair = (item["component"], item["cve_id"])
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    all_findings.append(item)

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    mode_tag = f"{source_type} · Offline" if offline_only else source_type
    scan_id = save_scan(
        target_name=_clean_display_name(target_name, "Unnamed Target"),
        source_type=mode_tag,
        component_count=len(capped),
        findings=all_findings,
        created_at=now_iso,
    )
    detail = get_scan_detail(scan_id)
    if detail is None:
        raise HTTPException(status_code=500, detail="Saved scan could not be loaded.")
    detail["live_requests"] = live_requests
    detail["skipped_components"] = skipped
    return detail


@app.post("/api/scan/manual")
async def scan_manual(req: ManualScanRequest):
    components = parse_manual_text(req.components_text)
    return await _execute_scan(req.target_name, "Typed packages", components, req.offline_only)


# Reads one byte past the limit so oversized files are rejected without loading them fully.
@app.post("/api/scan/file")
async def scan_file(
    target_name: str = Form("Dependency File", max_length=MAX_TARGET_NAME),
    offline_only: bool = Form(False),
    file: UploadFile = File(...),
):
    raw_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Dependency files must be 5 MB or smaller.")
    raw = raw_bytes.decode("utf-8", errors="ignore")
    filename = _clean_display_name(Path(file.filename or "").name, "deps.txt")
    try:
        components = parse_uploaded_file(filename, raw)
    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail="MAI could not read this file. Check that it is a complete, valid "
            "dependency file of a supported type.",
        ) from exc
    return await _execute_scan(
        target_name or filename,
        f"File ({filename})",
        components,
        offline_only,
    )


# fmt is "csv" or "md". Dismissed findings are left out of exports.
@app.get("/api/scans/{scan_id}/export/{fmt}")
def export_scan(scan_id: int, fmt: str):
    detail = get_scan_detail(scan_id)
    if not detail:
        raise HTTPException(status_code=404, detail="Scan not found")

    active_findings = [f for f in detail["findings"] if not f["dismissed"]]

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["Component", "CVE ID", "Severity", "CVSS", "Version", "CWE", "CISA KEV", "Published", "URL", "Description"])
        for f in active_findings:
            writer.writerow([
                _csv_cell(value)
                for value in (
                    f["component"], f["cve_id"], f["severity"], f["score"],
                    f["cvss_version"], f.get("cwe", ""), "YES" if f["is_kev"] else "NO",
                    f["published"], nvd_detail_url(f["cve_id"]), f["description"],
                )
            ])
        return PlainTextResponse(
            buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="mai-scan-{scan_id}.csv"'},
        )

    if fmt == "md":
        lines = [
            f"# MAI Vulnerability Report — {_md_text(detail['target_name'])}",
            f"- **Date:** {_md_text(detail['created_at'])}",
            f"- **Source:** {_md_text(detail['source_type'])}",
            f"- **Components:** {detail['component_count']} | **Active CVEs:** {len(active_findings)}",
            "",
            "| Component | CVE ID | Severity | CVSS | CWE | KEV | Published |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
        for f in active_findings:
            lines.append(
                f"| `{_md_code(f['component'])}` | {_md_cve_link(f['cve_id'])} | **{_md_text(f['severity'])}** "
                f"| {f['score'] if f['score'] is not None else '-'} | {_md_text(f.get('cwe')) or '-'} "
                f"| {'YES' if f['is_kev'] else '-'} | {_md_text(f['published'])} |"
            )
        return PlainTextResponse(
            "\n".join(lines),
            media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="mai-scan-{scan_id}.md"'},
        )

    raise HTTPException(status_code=400, detail="Use 'csv' or 'md'.")


# --- Quick CVE lookup (header search box) ---
@app.get("/api/cve/{cve_id}")
async def api_lookup_cve(cve_id: CveIdPath, offline_only: bool = False):
    api_key = get_setting("nvd_api_key", "")
    async with httpx.AsyncClient(timeout=25.0) as client:
        try:
            record, from_cache = await lookup_cve(client, cve_id, api_key=api_key, offline_only=offline_only)
        except httpx.HTTPError as exc:
            raise HTTPException(
                status_code=502, detail=f"Lookup for {cve_id} failed: {_nvd_error_message(exc)}"
            ) from exc
    if record is None:
        detail = (
            f"{cve_id} isn't saved on this computer. Turn off Offline mode to look it up on NIST."
            if offline_only and from_cache
            else f"NIST has no record of {cve_id}."
        )
        raise HTTPException(status_code=404, detail=detail)
    return {"item": record, "from_cache": from_cache, "live_requests": 0 if from_cache else 1}


# --- Latest AI CVEs, Saved watchlist and hidden items ---
@app.get("/api/ai-cves")
async def api_latest_ai_cves(refresh: bool = False, offline_only: bool = False):
    api_key = get_setting("nvd_api_key", "")
    async with httpx.AsyncClient(timeout=30.0) as client:
        try:
            return await fetch_latest_ai_cves(
                client,
                api_key=api_key,
                force_refresh=refresh,
                offline_only=offline_only,
            )
        except httpx.HTTPError as exc:
            raise HTTPException(
                status_code=502, detail=f"AI feed update failed: {_nvd_error_message(exc)}"
            ) from exc


# Saved CVEs keep the EPSS score from when they were saved; this swaps in the latest one.
def _with_latest_epss(items: list[dict]) -> list[dict]:
    feed = get_cached_ai_feed(allow_stale=True) or {}
    latest = {entry.get("cve_id"): entry for entry in feed.get("items", []) if isinstance(entry, dict)}
    for item in items:
        fresh = latest.get(item.get("cve_id"))
        if fresh and isinstance(fresh.get("epss"), (int, float)):
            item["epss"] = fresh["epss"]
            item["epss_percentile"] = fresh.get("epss_percentile")
    return items


@app.get("/api/ai-cves/saved")
def api_list_saved_ai_cves():
    items = list_saved_ai_cves()
    for item in items:
        item["url"] = nvd_detail_url(item.get("cve_id", ""))
    return {"items": _with_latest_epss([item for item in items if is_valid_cve_id(item.get("cve_id"))])}


@app.post("/api/ai-cves/saved")
def api_save_ai_cve(req: SaveAiCveRequest):
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    item = req.model_dump()
    item["url"] = nvd_detail_url(req.cve_id)
    return save_ai_cve(item, now_iso)


@app.patch("/api/ai-cves/saved/{cve_id}")
def api_update_saved_note(cve_id: CveIdPath, req: NoteUpdateRequest):
    if not update_ai_cve_note(cve_id, req.note):
        raise HTTPException(status_code=404, detail="Saved CVE not found")
    return {"cve_id": cve_id, "note": req.note.strip()}


@app.delete("/api/ai-cves/saved/{cve_id}")
def api_delete_saved_ai_cve(cve_id: CveIdPath):
    delete_saved_ai_cve(cve_id)
    return {"deleted": True}


@app.delete("/api/ai-cves/saved")
def api_clear_saved_ai_cves():
    return {"deleted": clear_saved_ai_cves()}


@app.get("/api/ai-cves/hidden")
def api_list_hidden_ai_cves():
    return {"ids": list_hidden_ai_cves()}


@app.post("/api/ai-cves/hidden")
def api_hide_ai_cve(req: HideAiCveRequest):
    hide_ai_cve(req.cve_id, datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
    return {"hidden": req.cve_id}


@app.delete("/api/ai-cves/hidden")
def api_clear_hidden_ai_cves():
    return {"restored": clear_hidden_ai_cves()}


@app.get("/api/ai-cves/saved/export/md")
def export_saved_ai_md():
    items = _with_latest_epss([item for item in list_saved_ai_cves() if is_valid_cve_id(item.get("cve_id"))])
    lines = [
        "# MAI — Saved AI CVEs Watchlist",
        f"- **Saved Count:** {len(items)}",
        "",
        "| CVE ID | Component | Severity | CVSS | EPSS | KEV | Published | Notes |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for f in items:
        score = f.get("score")
        epss = f.get("epss")
        if not isinstance(epss, (int, float)):
            epss_text = "-"
        elif epss < 0.001:
            epss_text = "<0.1%"
        else:
            epss_text = f"{epss * 100:.1f}%"
        lines.append(
            f"| {_md_cve_link(f['cve_id'])} | {_md_text(f.get('component')) or '-'} | **{_md_text(f.get('severity'))}** "
            f"| {score if isinstance(score, (int, float)) else '-'} | {epss_text} "
            f"| {'YES' if f.get('is_kev') else '-'} "
            f"| {_md_text(f.get('published', ''))} | {_md_text(f.get('note')) or '-'} |"
        )
    return PlainTextResponse(
        "\n".join(lines),
        media_type="text/markdown",
        headers={"Content-Disposition": 'attachment; filename="mai-saved-ai-cves.md"'},
    )
