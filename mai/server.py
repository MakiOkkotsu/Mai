"""The MAI web server: every button in the dashboard ends up calling a route in this file.

Notes:
- desktop.py starts this app on 127.0.0.1 and points the MAI window at it. I can also open
  the same address in a normal browser while MAI is running.
- Routes starting with /api/ return JSON. "/" returns the dashboard page and "/app.js" its script.
- The safety checks (local-only host, per-launch token, size limits, security headers) all
  live near the top, so every route gets them without me remembering to add them.
- The real work happens in other modules: db.py stores things, nvd_client.py talks to NIST,
  epss_client.py gets exploit likelihood scores from FIRST.org, parsers.py reads dependency
  files. This file mostly checks input and wires them together.
"""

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
    nvd_detail_url,
    query_component_cves,
)
from mai.parsers import parse_manual_text, parse_uploaded_file


def resource_path(relative: str) -> Path:
    # Finds a file that ships with MAI (like static/index.html).
    # When MAI runs as the packaged EXE, PyInstaller unpacks everything into a temp folder and
    # stores its location in sys._MEIPASS. When I run from source, that attribute doesn't exist,
    # so I fall back to the project folder (one level above this mai/ package).
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    return base / relative


# ---------------- Local-only security settings ----------------
# MAI should only ever talk to the person sitting at this computer. These settings make sure
# a random website open in another browser tab can't quietly use MAI behind my back.

# The "Host" header says which address the browser thinks it is talking to. I only answer
# 127.0.0.1 and localhost. This stops a trick called DNS rebinding, where an evil site makes
# its own domain name point at 127.0.0.1 so the browser treats MAI as "their" server.
ALLOWED_HOSTS = ["127.0.0.1", "localhost"]

# A brand-new random password ("session token") is made every time MAI starts.
# serve_dashboard() writes it into the page, app.js sends it back in the X-MAI-Token header
# on every API call, and the middleware below refuses calls without it. Other websites never
# see the page, so they can't know the token. Restarting MAI makes old tokens useless, which
# is why an old tab says "session expired" after a restart.
SESSION_TOKEN = secrets.token_urlsafe(32)
SESSION_TOKEN_HEADER = "X-MAI-Token"
SESSION_TOKEN_PLACEHOLDER = "__MAI_SESSION_TOKEN__"   # the text in index.html that gets swapped
TOKEN_EXEMPT_PATHS = {"/api/health"}                  # harmless "are you alive?" check, no token needed

# Size limits so nobody can choke MAI with giant input. Adjust here if real files get bigger.
MAX_UPLOAD_BYTES = 1_000_000          # largest dependency file I accept (1 MB)
MAX_REQUEST_BYTES = 2_000_000         # largest request body of any kind (2 MB)
MAX_COMPONENTS_TEXT = 20_000          # characters allowed in the "type your stack" box
MAX_TARGET_NAME = 120                 # characters allowed in a scan's name
MAX_NOTE_LENGTH = 2_000               # characters allowed in a watchlist note
MAX_SCAN_COMPONENTS = 40              # only the first 40 components get looked up (NVD rate limits)

# Extra instructions sent with every response that tell the browser to be strict:
# - Content-Security-Policy: only run scripts that come from MAI itself (no inline <script>,
#   no outside scripts), only fetch from MAI, and never let MAI be put inside a frame.
#   This is why app.js is a separate file and the HTML uses data-action instead of onclick.
# - X-Frame-Options / frame-ancestors: no other site can embed MAI in a hidden frame.
# - nosniff: the browser must trust the file type I send instead of guessing.
# - no-referrer: don't tell outside sites (like nvd.nist.gov) which page a link came from.
# - Cross-Origin-*: keep other sites' windows and requests away from MAI's pages.
# - Permissions-Policy: MAI never needs the camera, mic, location, payments or USB.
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

# The only values I accept when the dashboard saves an AI CVE to the watchlist.
# Anything else gets replaced with a safe default by SaveAiCveRequest below.
ALLOWED_CVSS_VERSIONS = {"4.0", "3.1", "3.0", "2.0", "-"}
ALLOWED_AI_TAGS = {"MCP", "LLM / AGENTS", "INFERENCE", "AI / ML"}


# Open (and if needed create, migrate or encrypt) the database once, before any request arrives.
# The interactive API docs pages (/docs, /redoc, /openapi.json) are switched off: users don't
# need them and they'd just be extra pages to protect.
init_db()
app = FastAPI(
    title="MAI Vulnerability Scanner",
    version="1.3.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
# Everything inside the static/ folder (help page, icons, etc.) is served under /static/...
app.mount("/static", StaticFiles(directory=str(resource_path("static"))), name="static")


def _forbidden(detail: str) -> JSONResponse:
    # Small shortcut for a "403 Forbidden" reply with a message the dashboard can show.
    return JSONResponse({"detail": detail}, status_code=403)


def _origin_is_local(request: Request) -> bool:
    # Browsers stamp each request with where it came from:
    # - "Origin" is the site that made the request. If it's there, it must be MAI's own address.
    # - "Sec-Fetch-Site" says same-origin / same-site / cross-site / none. I only accept
    #   same-origin (MAI's own page) or none (typed into the address bar). If the header is
    #   missing (older tools, tests), I treat it as same-origin; the token check still applies.
    origin = request.headers.get("origin")
    if origin is not None and origin != f"http://{request.headers.get('host', '')}":
        return False
    return request.headers.get("sec-fetch-site", "same-origin") in {"same-origin", "none"}


def _token_is_valid(request: Request) -> bool:
    # Does the request carry this launch's token? compare_digest takes the same time whether
    # the guess is close or not, so nobody can figure the token out by timing the replies.
    supplied = request.headers.get(SESSION_TOKEN_HEADER, "")
    return bool(supplied) and secrets.compare_digest(
        supplied.encode("utf-8"), SESSION_TOKEN.encode("utf-8")
    )


@app.middleware("http")
async def local_request_guard(request: Request, call_next):
    # Middleware = code that runs around EVERY request, before and after the route itself.
    # For /api/ calls I check, in order: came from MAI's own page? has the right token?
    # not too big? If any check fails, the route never runs and I send back an error instead.
    # Then, whatever happened, every response gets the SECURITY_HEADERS from above.
    # (setdefault means a route can still set its own value for a header if it ever needs to.)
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


# Middleware runs like layers of an onion: the one added LAST is the outermost, so it runs FIRST.
# That's what I want here: a request with a weird Host header is turned away before anything else.
app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)


# ---------------- Request models ----------------
# A "model" describes what a request body must look like. FastAPI (via Pydantic) checks each
# incoming request against it and automatically replies "422 Unprocessable" if something is
# missing, the wrong type or too long, so my route code only ever sees clean data.

# Use this type for a CVE ID that's part of the URL (like /api/ai-cves/saved/CVE-2025-1234).
# Anything that doesn't look like a real CVE ID is rejected before my code runs.
CveIdPath = Annotated[str, PathParam(pattern=CVE_ID_PATTERN, max_length=24)]


class ManualScanRequest(BaseModel):
    # What the "Scan" button sends when I type components into the text box.
    target_name: str = Field("Manual Audit", max_length=MAX_TARGET_NAME)
    components_text: str = Field(..., max_length=MAX_COMPONENTS_TEXT)
    offline_only: bool = False


class SettingsRequest(BaseModel):
    # What the Settings window sends when I save (or clear) my NVD API key.
    # An empty string means "remove my key".
    nvd_api_key: str = Field("", max_length=128)

    @field_validator("nvd_api_key")
    @classmethod
    def _check_key(cls, value: str) -> str:
        # Trim stray spaces from copy-paste, then make sure it only has the characters NVD
        # keys actually use. This keeps junk (or anything sneaky) out of the stored secret.
        value = value.strip()
        if value and not re.fullmatch(r"[A-Za-z0-9-]{8,128}", value):
            raise ValueError("An NVD API key contains only letters, numbers, and dashes.")
        return value


# The sort choices offered in the two "Sort" dropdowns. If I add a new option in the dropdown
# (index.html) and in SORTERS (app.js), I also have to add it here, or saving it gets a 422.
# "epss" (exploit likelihood) is only offered for the AI feed, because only the feed has EPSS.
AiSort = Literal["newest", "oldest", "score_desc", "score_asc", "kev", "epss"]
FindingSort = Literal["risk", "newest", "oldest", "score_desc", "score_asc", "component"]
DEFAULT_AI_SORT = "newest"
DEFAULT_FINDING_SORT = "risk"


class PreferencesRequest(BaseModel):
    # Display preferences (Grade Labels switch and the two sort dropdowns).
    # The dashboard sends only the one that changed; anything left out (None) keeps its saved value.
    grade_labels: bool | None = None
    ai_sort: AiSort | None = None
    finding_sort: FindingSort | None = None


class SaveAiCveRequest(BaseModel):
    # What the "+ Save" button sends: a copy of one row from the AI feed.
    # The data came from the browser, so I don't fully trust it. The CVE ID must look real,
    # and the other fields get "cleaned up" by the validators below instead of rejected.
    # There is deliberately no "url" field: the NVD link is always rebuilt from cve_id,
    # so a saved item can never point somewhere other than nvd.nist.gov.
    cve_id: str = Field(..., pattern=CVE_ID_PATTERN, max_length=24)
    severity: str = Field("UNKNOWN", max_length=16)
    score: float | None = Field(None, ge=0, le=10)
    epss: float | None = Field(None, ge=0, le=1)              # exploit likelihood, 0 to 1
    epss_percentile: float | None = Field(None, ge=0, le=1)   # rank against all CVEs, 0 to 1
    cvss_version: str = Field("-", max_length=8)
    cwe: str = Field("", max_length=32)
    is_kev: bool = False
    published: str = Field("", max_length=10)
    description: str = Field("", max_length=20_000)
    cisa_action: str = Field("", max_length=4_000)
    tags: list[str] = Field(default_factory=list, max_length=10)

    @field_validator("severity")
    @classmethod
    def _check_severity(cls, value: str) -> str:
        # Each validator below follows the same idea: keep the value if it's one I expect,
        # otherwise quietly swap in a harmless default.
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


class HideAiCveRequest(BaseModel):
    # What the × button in the AI feed sends: just the CVE ID to hide.
    cve_id: str = Field(..., pattern=CVE_ID_PATTERN, max_length=24)


class NoteUpdateRequest(BaseModel):
    # What the notes box on a saved CVE sends when I finish typing.
    note: str = Field("", max_length=MAX_NOTE_LENGTH)


# ---------------- Export helpers ----------------
# CVE descriptions come from the internet, so they could contain anything. These helpers make
# sure that text stays plain text when it lands in a CSV or Markdown report.

# If a CSV cell starts with one of these, Excel / Sheets may treat it as a formula and run it.
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
# Characters that mean something special in Markdown (links, bold, tables, HTML...).
_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()<>#+!|~])")


def _csv_cell(value) -> str:
    """Stop spreadsheet apps from running a cell as a formula (CSV injection).

    Putting a ' in front makes Excel show the text as-is instead of calculating it.
    """
    if value is None:
        return ""
    text = str(value)
    return "'" + text if text.startswith(_CSV_FORMULA_PREFIXES) else text


def _md_text(value) -> str:
    """Escape Markdown so data cannot add links, images, HTML, or break table cells.

    First squash all whitespace (including newlines, which would break a table row) into
    single spaces, then put a backslash in front of every special character.
    """
    text = " ".join(str(value or "").split())
    return _MD_SPECIAL.sub(r"\\\1", text)


def _md_code(value) -> str:
    # For text shown inside `backticks` (component names). Inside backticks, backslash escapes
    # don't work, so I swap out the backtick itself and escape the table divider | instead.
    text = " ".join(str(value or "").split())
    return text.replace("`", "'").replace("|", "\\|")


def _md_cve_link(cve_id: str) -> str:
    # Build a clickable [CVE-...](nvd link). The link comes from nvd_detail_url(), which only
    # returns a URL for a valid CVE ID, so nothing else can sneak into the link part.
    url = nvd_detail_url(cve_id)
    return f"[{cve_id}]({url})" if url else _md_text(cve_id)


def _clean_display_name(value: str, fallback: str) -> str:
    # Scan names and uploaded file names: drop invisible/control characters, trim, cut to a
    # sensible length. If nothing is left, use the fallback name instead.
    cleaned = "".join(ch for ch in value if ch.isprintable()).strip()
    return cleaned[:MAX_TARGET_NAME] or fallback


def _nvd_error_message(exc: httpx.HTTPError) -> str:
    # Turn a network error into a short, friendly sentence for the dashboard.
    # I don't pass the raw error text along: it can be long and confusing, and it might
    # include the request URL (and so details I'd rather not show).
    if isinstance(exc, httpx.HTTPStatusError):
        return f"NIST NVD returned HTTP {exc.response.status_code}."
    if isinstance(exc, httpx.TimeoutException):
        return "The request to NIST NVD timed out."
    return "MAI could not reach NIST NVD. Check your internet connection."


# ---------------- Routes ----------------
# Each @app.get / @app.post / ... line connects a web address to the function under it.
# GET = read something, POST = create/send something, PATCH = change part of something,
# DELETE = remove something. The matching fetch calls live in static/app.js.

@app.get("/api/health")
def health():
    # A quick "is MAI running?" check. Needs no token and reveals nothing private.
    return {"status": "ok", "app": "MAI"}


@app.get("/")
def serve_dashboard():
    # Send the dashboard page with this launch's session token written into it.
    # "no-store" tells the browser not to keep a copy, so an old token is never reused
    # from cache after MAI restarts.
    index_file = resource_path("static/index.html")
    if not index_file.exists():
        raise HTTPException(status_code=404, detail="Dashboard UI not found")
    html = index_file.read_text(encoding="utf-8").replace(SESSION_TOKEN_PLACEHOLDER, SESSION_TOKEN)
    return HTMLResponse(html, headers={"Cache-Control": "no-store"})


@app.get("/app.js")
def serve_dashboard_script():
    # The dashboard's JavaScript. It sits at /app.js (next to "/") so index.html can load it
    # with a plain relative path, both in the MAI window and in a normal browser.
    return FileResponse(resource_path("static/app.js"), media_type="text/javascript")


@app.get("/api/settings")
def read_settings():
    # Everything the dashboard needs to know at startup about my settings.
    # The API key itself never goes back to the page: only "is there one?" and the last
    # 4 characters, so I can recognise which key is saved.
    key = get_setting("nvd_api_key", "")
    masked = ("••••" + key[-4:]) if len(key) > 8 else ("••••" if key else "")
    return {
        "has_api_key": bool(key),
        "masked_key": masked,
        "grade_labels": get_setting("grade_labels", "0") == "1",
        "ai_sort": _stored_choice("ai_sort", AiSort, DEFAULT_AI_SORT),
        "finding_sort": _stored_choice("finding_sort", FindingSort, DEFAULT_FINDING_SORT),
    }


def _stored_choice(key: str, allowed, default: str) -> str:
    # Read a saved dropdown choice, but only trust it if it's still one of the allowed options
    # (get_args pulls the list out of a Literal[...] type). If I ever remove an option, people
    # who had it saved simply fall back to the default instead of getting an error.
    value = get_setting(key, default)
    return value if value in get_args(allowed) else default


@app.post("/api/settings")
def update_settings(payload: SettingsRequest):
    # Save the NVD API key. set_setting() sends it to Windows Credential Manager, not the database.
    set_setting("nvd_api_key", payload.nvd_api_key)
    return {"saved": True, "has_api_key": bool(payload.nvd_api_key)}


@app.post("/api/settings/preferences")
def update_preferences(payload: PreferencesRequest):
    # Why save these here and not in the browser's localStorage? The MAI window runs in
    # private mode and forgets browser storage every time it closes. The encrypted database
    # doesn't, so my choices are still there next time I open MAI.
    if payload.grade_labels is not None:
        set_setting("grade_labels", "1" if payload.grade_labels else "0")
    if payload.ai_sort is not None:
        set_setting("ai_sort", payload.ai_sort)
    if payload.finding_sort is not None:
        set_setting("finding_sort", payload.finding_sort)
    return {"saved": True}


@app.post("/api/cache/clear")
def wipe_cache():
    # "Clear Cache" in Settings: forget saved NVD lookups so the next scan asks NIST fresh.
    # Scans, saved CVEs and notes are not touched.
    clear_cache()
    return {"cleared": True}


@app.get("/api/scans")
def api_list_scans():
    # The Scan History list (summaries only, no findings).
    return {"scans": list_scans()}


@app.get("/api/scans/{scan_id}")
def api_get_scan(scan_id: int):
    # One scan with all of its findings, used when I click a scan in the history.
    # "scan_id: int" means FastAPI rejects anything that isn't a whole number.
    detail = get_scan_detail(scan_id)
    if not detail:
        raise HTTPException(status_code=404, detail="Scan not found")
    return detail


@app.delete("/api/scans")
def api_clear_scans():
    # "Clear history" in Scan History: removes every scan and its findings. Returns how many went.
    return {"deleted": clear_scans()}


@app.delete("/api/scans/{scan_id}")
def api_delete_scan(scan_id: int):
    # The × next to one scan in Scan History.
    delete_scan(scan_id)
    return {"deleted": True}


@app.patch("/api/findings/{finding_id}/dismiss")
def api_dismiss_finding(finding_id: int):
    # Dismiss / un-dismiss one finding (flips it each time). Dismissed findings stay saved but
    # drop to the bottom of the table and are left out of exports.
    state = toggle_dismiss_finding(finding_id)
    if state is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return {"id": finding_id, "dismissed": state}


async def _execute_scan(
    target_name: str,
    source_type: str,
    components: list[str],
    offline_only: bool = False,
) -> dict:
    # Both kinds of scan (typed-in and uploaded file) end up here once they've been turned into
    # a list of components like ["fastapi 0.100", "react 18.2"].
    # Steps: look each component up (cache first, NIST if needed), drop duplicate findings,
    # save the scan to the database, then send the saved scan back to the dashboard.
    if not components:
        raise HTTPException(status_code=400, detail="No valid components found to scan.")

    api_key = get_setting("nvd_api_key", "")
    capped = components[:MAX_SCAN_COMPONENTS]          # only the first 40, see MAX_SCAN_COMPONENTS
    all_findings: list[dict] = []
    seen_pairs: set[tuple[str, str]] = set()            # (component, CVE) pairs I've already added
    live_requests = 0                                   # how many lookups actually went to NIST

    # One shared connection for the whole scan; any single NIST call that takes over 25s fails.
    async with httpx.AsyncClient(timeout=25.0) as client:
        for comp in capped:
            try:
                results, from_cache = await query_component_cves(
                    client, comp, api_key=api_key, offline_only=offline_only
                )
            except httpx.HTTPError as exc:
                # 502 = "the server I depend on (NIST) had a problem". The scan stops here and
                # nothing is saved, so I don't end up with a half-finished scan in the history.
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

    # Save the scan. The time is stored in UTC so it means the same thing on any computer.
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
    return detail


@app.post("/api/scan/manual")
async def scan_manual(req: ManualScanRequest):
    # Scan the components I typed into the text box.
    components = parse_manual_text(req.components_text)
    return await _execute_scan(req.target_name, "Manual Stack", components, req.offline_only)


@app.post("/api/scan/file")
async def scan_file(
    target_name: str = Form("Dependency File", max_length=MAX_TARGET_NAME),
    offline_only: bool = Form(False),
    file: UploadFile = File(...),
):
    # Scan an uploaded requirements.txt, package.json or go.mod.
    # The reading itself happens in parsers.parse_uploaded_file(); to support a new file type,
    # add it there (and to the file picker in index.html).
    # Reading ONE byte more than the limit is a cheap way to tell "too big" without loading
    # a huge file into memory.
    raw_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Dependency files must be 1 MB or smaller.")
    raw = raw_bytes.decode("utf-8", errors="ignore")    # skip any bytes that aren't valid text
    # Path(...).name keeps only the file name, dropping any folder path the browser sent.
    filename = _clean_display_name(Path(file.filename or "").name, "deps.txt")
    try:
        components = parse_uploaded_file(filename, raw)
    except Exception as exc:
        # A broken file shouldn't crash the scan or show a scary Python error,
        # just a plain message telling me what MAI expects.
        raise HTTPException(
            status_code=400,
            detail="MAI could not read this file. Check that it is a valid "
            "requirements.txt, package.json, or go.mod file.",
        ) from exc
    return await _execute_scan(
        target_name or filename,
        f"File ({filename})",
        components,
        offline_only,
    )


@app.get("/api/scans/{scan_id}/export/{fmt}")
def export_scan(scan_id: int, fmt: str):
    # The "Export CSV" / "Export MD" buttons on a scan. To add another format, add an
    # "if fmt == ..." block here and a matching button + downloadFile() call in app.js.
    # Every value from the scan goes through _csv_cell / _md_text / _md_code first, and links
    # are rebuilt from the CVE ID, so a strange CVE description can't break the report.
    detail = get_scan_detail(scan_id)
    if not detail:
        raise HTTPException(status_code=404, detail="Scan not found")

    # Dismissed findings are left out of reports.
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
        # "attachment" tells the browser to save it as a file instead of showing it.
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


# ---------------- Latest AI CVEs & Saved Watchlist ----------------
# The AI tab has three lists, all stored separately:
# - the feed itself (newest AI-related CVEs from NIST, with EPSS scores from FIRST.org,
#   cached in the database),
# - "saved" = my watchlist, with notes; it stays even if a CVE drops out of the feed,
# - "hidden" = feed rows I've removed with ×; they stay hidden after refreshes until I
#   click "Clear hidden".

@app.get("/api/ai-cves")
async def api_latest_ai_cves(refresh: bool = False, offline_only: bool = False):
    # Load the AI feed. Normally this returns the cached copy; refresh=true ("Update from NIST")
    # asks NIST for the newest CVEs (and FIRST.org for their EPSS scores).
    # offline_only=true never touches the internet.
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


def _with_latest_epss(items: list[dict]) -> list[dict]:
    # A saved CVE keeps the EPSS score it had on the day I saved it. EPSS changes daily, so if
    # the current feed has a score for the same CVE, show that newer one instead.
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
    # My watchlist. The NVD link is rebuilt for each item, and anything with an ID that
    # doesn't look like a real CVE is skipped (belt and braces in case old data is odd).
    items = list_saved_ai_cves()
    for item in items:
        item["url"] = nvd_detail_url(item.get("cve_id", ""))
    return {"items": _with_latest_epss([item for item in items if is_valid_cve_id(item.get("cve_id"))])}


@app.post("/api/ai-cves/saved")
def api_save_ai_cve(req: SaveAiCveRequest):
    # "+ Save": add a feed row to my watchlist (the link is built here, never taken from the page).
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    item = req.model_dump()
    item["url"] = nvd_detail_url(req.cve_id)
    return save_ai_cve(item, now_iso)


@app.patch("/api/ai-cves/saved/{cve_id}")
def api_update_saved_note(cve_id: CveIdPath, req: NoteUpdateRequest):
    # Save the note I typed on a watchlist item.
    if not update_ai_cve_note(cve_id, req.note):
        raise HTTPException(status_code=404, detail="Saved CVE not found")
    return {"cve_id": cve_id, "note": req.note.strip()}


@app.delete("/api/ai-cves/saved/{cve_id}")
def api_delete_saved_ai_cve(cve_id: CveIdPath):
    # Remove one CVE (and its note) from my watchlist: the × in the Saved view, or
    # "Hide and remove from Saved" in the feed.
    delete_saved_ai_cve(cve_id)
    return {"deleted": True}


@app.delete("/api/ai-cves/saved")
def api_clear_saved_ai_cves():
    # "Clear all saved": empties the watchlist, notes included. Returns how many were removed.
    return {"deleted": clear_saved_ai_cves()}


@app.get("/api/ai-cves/hidden")
def api_list_hidden_ai_cves():
    # The CVE IDs I've hidden from the feed; app.js filters them out when showing the table.
    return {"ids": list_hidden_ai_cves()}


@app.post("/api/ai-cves/hidden")
def api_hide_ai_cve(req: HideAiCveRequest):
    # × on a feed row: remember to hide this CVE. Hiding it twice is harmless.
    hide_ai_cve(req.cve_id, datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
    return {"hidden": req.cve_id}


@app.delete("/api/ai-cves/hidden")
def api_clear_hidden_ai_cves():
    # "Clear hidden": bring every hidden CVE back into the feed. Returns how many came back.
    return {"restored": clear_hidden_ai_cves()}


@app.get("/api/ai-cves/saved/export/md")
def export_saved_ai_md():
    # "Export Saved MD": a Markdown table of my saved CVEs and notes, escaped the same way as
    # the scan reports so a note or description can't break the table or add hidden links.
    items = _with_latest_epss([item for item in list_saved_ai_cves() if is_valid_cve_id(item.get("cve_id"))])
    lines = [
        "# MAI — Saved AI CVEs Watchlist",
        f"- **Saved Count:** {len(items)}",
        "",
        "| CVE ID | Severity | CVSS | EPSS | KEV | Published | Notes |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for f in items:
        score = f.get("score")
        epss = f.get("epss")
        # EPSS is stored as 0 to 1; show it as a percentage like the dashboard does.
        # Most CVEs score well under 1%, so anything below 0.1% is written as "<0.1%".
        if not isinstance(epss, (int, float)):
            epss_text = "-"
        elif epss < 0.001:
            epss_text = "<0.1%"
        else:
            epss_text = f"{epss * 100:.1f}%"
        lines.append(
            f"| {_md_cve_link(f['cve_id'])} | **{_md_text(f.get('severity'))}** "
            f"| {score if isinstance(score, (int, float)) else '-'} | {epss_text} "
            f"| {'YES' if f.get('is_kev') else '-'} "
            f"| {_md_text(f.get('published', ''))} | {_md_text(f.get('note')) or '-'} |"
        )
    return PlainTextResponse(
        "\n".join(lines),
        media_type="text/markdown",
        headers={"Content-Disposition": 'attachment; filename="mai-saved-ai-cves.md"'},
    )
