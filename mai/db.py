"""MAI's database: everything that gets saved between sessions lives here.

Note to self, how storage works:
  - All data is in ONE file: %USERPROFILE%\\.mai-scanner\\mai.db
  - It's a SQLite database, encrypted with SQLCipher (an encrypted version of SQLite).
    Without the key, the file is just random-looking bytes.
  - The key is a random 64-character code stored in Windows Credential Manager
    (see secure_storage.py), never in a file.
  - The NVD API key is NOT in this database either; it's also in Credential Manager.

Tables (created in init_db below):
  settings        small preferences (grade labels, sort order)
  cve_cache       NVD results per component, reused for 24 hours
  ai_cve_feed     the last AI feed download, reused for 12 hours
  saved_ai_cves   the Saved watchlist, with my notes
  hidden_ai_cves  CVEs I hid from the AI feed with the x button
  scans           one row per scan (name, date, counts)
  findings        one row per CVE found in a scan (linked to its scan by scan_id)

SQL safety rule: values always go in through "?" placeholders, never pasted into the SQL
text. That's what prevents SQL injection.
"""

import json
import os
import secrets
import sqlite3 as plain_sqlite3   # normal (unencrypted) SQLite, only used to read OLD databases
import string
import time
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    # Only read by the editor (Pylance), never when MAI runs. sqlcipher3 is a compiled
    # module, so the editor can't see inside it and wrongly flags sqlite3.connect, Row,
    # DatabaseError, etc. as missing. It has exactly the same API as the built-in sqlite3,
    # so I let the editor check my code against that instead.
    import sqlite3
else:
    from sqlcipher3 import dbapi2 as sqlite3   # encrypted SQLite; works just like the normal one

from mai.secure_storage import (
    DATABASE_KEY_NAME,
    NVD_API_KEY_NAME,
    delete_secret,
    get_secret,
    set_secret,
)

# Where the data lives. Path.home() is C:\Users\<name> on Windows.
APP_DIR = Path.home() / ".mai-scanner"
APP_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = APP_DIR / "mai.db"
# Temporary name for an old unencrypted database while it's being converted (see below).
LEGACY_PLAINTEXT_PATH = APP_DIR / "mai.db.plaintext-old"
# The unlocked key, kept in memory once init_db() has run.
_DATABASE_KEY: str | None = None
# Every UNencrypted SQLite file starts with these exact 16 bytes. Encrypted files don't,
# which is how I can tell the two apart without the key.
_SQLITE_HEADER = b"SQLite format 3\x00"
# How long cached NIST results count as fresh.
CACHE_TTL_SECONDS = 86400       # 24 hours for component lookups
AI_FEED_TTL_SECONDS = 43200     # 12 hours for the AI feed


class DatabaseSecurityError(RuntimeError):
    """Raised when MAI can't safely open or convert its database.

    The message is shown to the user in a pop-up, so it should say what to do.
    """


def _validate_database_key(key: str) -> None:
    # The key must be exactly 64 hex characters (0-9, a-f). Checking this also matters for
    # security: the key gets placed into a SQL command below, and hex can't break out of it.
    if len(key) != 64 or any(character not in string.hexdigits for character in key):
        raise DatabaseSecurityError(
            "MAI's database encryption key is invalid. The database was not changed."
        )


def _is_plaintext_database() -> bool:
    """True if mai.db exists but is NOT encrypted (an old version of MAI made it)."""
    if not DB_PATH.exists():
        return False
    if DB_PATH.stat().st_size == 0:
        return True  # an empty file: treat it as unencrypted so it gets set up properly
    with DB_PATH.open("rb") as database_file:
        return database_file.read(len(_SQLITE_HEADER)) == _SQLITE_HEADER


def _read_legacy_api_key() -> str:
    """Read the NVD API key an old version saved inside the database (if any)."""
    conn = plain_sqlite3.connect(str(DB_PATH))
    try:
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
        }
        if "settings" not in tables:
            return ""
        row = conn.execute(
            "SELECT value FROM settings WHERE key = ?", ("nvd_api_key",)
        ).fetchone()
        return str(row[0]).strip() if row and row[0] else ""
    finally:
        conn.close()  # "finally" runs even if something above failed


def _remove_legacy_api_key() -> None:
    """Delete the old API key row so it doesn't get copied into the new database."""
    conn = plain_sqlite3.connect(str(DB_PATH))
    try:
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
        }
        if "settings" in tables:
            conn.execute("DELETE FROM settings WHERE key = ?", ("nvd_api_key",))
        conn.commit()
        # SQLite can keep recent changes in a separate "-wal" file. This folds them back into
        # the main file. If it can't (e.g. another MAI is open), stop rather than risk data.
        checkpoint = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        if checkpoint and checkpoint[0] != 0:
            raise DatabaseSecurityError(
                "MAI could not safely checkpoint its existing database. "
                "Close any other MAI instances and try again; the database was not replaced."
            )
    finally:
        conn.close()


def _scrub_and_delete(path: Path) -> None:
    """Overwrite a file with zeros, then delete it.

    A normal delete only removes the file's name; the old bytes can stay on the disk and be
    recovered with special tools. Zeroing first makes the old unencrypted data much harder
    to get back. (Not perfect on SSDs, which is why the README also suggests BitLocker.)
    """
    if not path.exists():
        return
    size = path.stat().st_size
    with path.open("r+b") as handle:
        remaining = size
        chunk = b"\x00" * 65536  # write 64 KB of zeros at a time
        while remaining > 0:
            step = min(remaining, len(chunk))
            handle.write(chunk[:step])
            remaining -= step
        handle.flush()
        os.fsync(handle.fileno())  # make Windows actually write it to disk now
    path.unlink()


def _remove_sqlite_sidecars(database_path: Path, scrub: bool = False) -> None:
    """Remove SQLite's helper files (mai.db-wal, mai.db-shm, mai.db-journal) if they exist."""
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = Path(str(database_path) + suffix)
        if sidecar.exists():
            if scrub:
                _scrub_and_delete(sidecar)
            else:
                sidecar.unlink()


def _finish_interrupted_migration() -> None:
    """Tidy up if a previous conversion was cut off halfway (e.g. the PC lost power)."""
    if not LEGACY_PLAINTEXT_PATH.exists():
        return
    if not DB_PATH.exists():
        # The encrypted copy never arrived: put the original back so it gets converted again.
        os.replace(LEGACY_PLAINTEXT_PATH, DB_PATH)
    elif not _is_plaintext_database():
        # The encrypted copy is in place; the leftover old file just needs wiping.
        _scrub_and_delete(LEGACY_PLAINTEXT_PATH)


def _encrypt_existing_database(key: str) -> None:
    """Make an encrypted copy of the old database, check it, then swap it in."""
    temp_path = DB_PATH.with_name(DB_PATH.name + ".encrypted.tmp")
    if temp_path.exists():
        temp_path.unlink()
    _remove_sqlite_sidecars(temp_path)

    # SQLCipher wants a raw hex key written like "x'abc123...'". The key was checked to be
    # pure hex in _validate_database_key, so building this text is safe.
    key_literal = f'"x\'{key}\'"'
    try:
        # 1. Copy everything from the old file into a new encrypted file.
        conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
        try:
            conn.execute(
                f"ATTACH DATABASE ? AS encrypted KEY {key_literal}",
                (str(temp_path),),
            )
            conn.execute("SELECT sqlcipher_export('encrypted')").fetchone()
            conn.execute("DETACH DATABASE encrypted")
        finally:
            conn.close()

        # 2. Open the new copy with the key and make sure it isn't damaged.
        conn = sqlite3.connect(str(temp_path), check_same_thread=False)
        try:
            conn.execute(f"PRAGMA key = {key_literal}")
            conn.execute("PRAGMA cipher_compatibility = 4")
            result = conn.execute("PRAGMA integrity_check").fetchone()
            if not result or result[0] != "ok":
                raise DatabaseSecurityError(
                    "MAI could not verify the encrypted database. "
                    "The original database was kept."
                )
        finally:
            conn.close()
        # 3. Double-check it really is encrypted (it must NOT start with the plain header).
        with temp_path.open("rb") as encrypted_file:
            if encrypted_file.read(len(_SQLITE_HEADER)) == _SQLITE_HEADER:
                raise DatabaseSecurityError(
                    "MAI's migration output was not encrypted. "
                    "The original database was kept."
                )

        # 4. Swap files: old -> temporary name, new -> mai.db, then wipe the old one.
        #    Doing it in this order means there's always a full copy of the data on disk.
        _remove_sqlite_sidecars(DB_PATH, scrub=True)
        os.replace(DB_PATH, LEGACY_PLAINTEXT_PATH)
        os.replace(temp_path, DB_PATH)
        _scrub_and_delete(LEGACY_PLAINTEXT_PATH)
    finally:
        # If anything failed, delete the half-made copy; the original stays untouched.
        if temp_path.exists():
            temp_path.unlink()


def _migrate_plaintext_database(key: str) -> None:
    """Move the old API key into Credential Manager, then encrypt the old database."""
    legacy_api_key = _read_legacy_api_key()
    saved_api_key = get_secret(NVD_API_KEY_NAME)
    if legacy_api_key:
        if saved_api_key is None:
            set_secret(NVD_API_KEY_NAME, legacy_api_key)
        elif saved_api_key != legacy_api_key:
            # Two different keys and no way to know which is right: don't guess, stop.
            raise DatabaseSecurityError(
                "A different NVD API key already exists in Windows Credential Manager. "
                "MAI left the existing database unchanged."
            )

    _remove_legacy_api_key()
    _encrypt_existing_database(key)


# ---------------------------------------------------------------------------
# Opening the database and creating tables
# ---------------------------------------------------------------------------

def get_conn() -> sqlite3.Connection:
    """Open an unlocked connection to the encrypted database.

    Every database function below starts with `with get_conn() as conn:`. Using "with"
    saves the changes automatically at the end (or undoes them if there was an error).
    """
    if _DATABASE_KEY is None:
        raise DatabaseSecurityError("MAI's encrypted database has not been initialized.")
    key_literal = f'"x\'{_DATABASE_KEY}\'"'
    # check_same_thread=False: the web server may use the connection from different threads.
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    try:
        conn.execute(f"PRAGMA key = {key_literal}")
        conn.execute("PRAGMA cipher_compatibility = 4")
        # Reading something is the real test: a wrong key only fails at this point.
        conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone()
    except sqlite3.DatabaseError as exc:
        conn.close()
        raise DatabaseSecurityError(
            "MAI could not unlock its encrypted database. Check that the Windows "
            "account and Credential Manager entry used by MAI are available. "
            "Your database was not replaced."
        ) from exc
    # Row lets me read columns by name (row["note"]) instead of by position (row[2]).
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Runs once when MAI starts: get the key, convert old data if needed, create tables."""
    global _DATABASE_KEY

    _finish_interrupted_migration()
    key = get_secret(DATABASE_KEY_NAME)
    if key is None:
        # No key saved. If an ENCRYPTED database already exists, its key has been lost.
        # Making a new key would make that data unreadable forever, so refuse instead.
        if DB_PATH.exists() and not _is_plaintext_database():
            raise DatabaseSecurityError(
                "MAI found an encrypted database but its key is missing from Windows "
                "Credential Manager. It will not create a replacement database."
            )
        # First launch: make a brand-new random key (32 random bytes = 64 hex characters).
        key = secrets.token_hex(32)
        set_secret(DATABASE_KEY_NAME, key)
    _validate_database_key(key)

    if _is_plaintext_database():
        _migrate_plaintext_database(key)
    _DATABASE_KEY = key

    # Create any tables that don't exist yet ("IF NOT EXISTS" makes this safe to run every
    # launch). To add a table, add it here. To add a column to an existing table, ALSO add
    # an "ALTER TABLE" line in the loop further down, so existing users' databases get it.
    # A table explainer is in the note at the top of this file.
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS cve_cache (
                query_key TEXT PRIMARY KEY,
                payload TEXT NOT NULL,
                fetched_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ai_cve_feed (
                feed_key TEXT PRIMARY KEY,
                payload TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                fetched_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS saved_ai_cves (
                cve_id TEXT PRIMARY KEY,
                payload TEXT NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                saved_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS hidden_ai_cves (
                cve_id TEXT PRIMARY KEY,
                hidden_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_name TEXT NOT NULL,
                source_type TEXT NOT NULL,
                component_count INTEGER NOT NULL,
                finding_count INTEGER NOT NULL,
                critical_count INTEGER NOT NULL,
                high_count INTEGER NOT NULL,
                kev_count INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                component TEXT NOT NULL,
                cve_id TEXT NOT NULL,
                severity TEXT NOT NULL,
                score REAL,
                cvss_version TEXT,
                cwe TEXT DEFAULT '',
                is_kev INTEGER NOT NULL,
                dismissed INTEGER NOT NULL DEFAULT 0,
                published TEXT,
                description TEXT,
                cisa_action TEXT,
                url TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );
            """
        )
        # Columns added in later versions. On databases that already have them, SQLite
        # raises an error, which just means "already done", so it's ignored.
        for stmt in (
            "ALTER TABLE findings ADD COLUMN cwe TEXT DEFAULT ''",
            "ALTER TABLE findings ADD COLUMN dismissed INTEGER NOT NULL DEFAULT 0",
        ):
            try:
                conn.execute(stmt)
            except sqlite3.OperationalError:
                pass


# ---------------------------------------------------------------------------
# Settings (simple key -> value pairs)
# ---------------------------------------------------------------------------

def get_setting(key: str, default: str = "") -> str:
    # Special case: the NVD API key lives in Credential Manager, not in the settings table.
    if key == "nvd_api_key":
        return get_secret(NVD_API_KEY_NAME) or default
    with get_conn() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default


def set_setting(key: str, value: str) -> None:
    if key == "nvd_api_key":
        # Saving an empty key means "remove my key".
        normalized_value = value.strip()
        if normalized_value:
            set_secret(NVD_API_KEY_NAME, normalized_value)
        else:
            delete_secret(NVD_API_KEY_NAME)
        # Belt and braces: make sure no copy of the key is ever left in the database.
        with get_conn() as conn:
            conn.execute("DELETE FROM settings WHERE key = ?", (key,))
        return

    # "Upsert": insert the setting, or update it if it already exists.
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value.strip()),
        )


# ---------------------------------------------------------------------------
# Caches: saved NIST answers so MAI doesn't ask the same question twice in a row
# ---------------------------------------------------------------------------

def get_cached_cves(query_key: str) -> list[dict] | None:
    """Return cached results for a component, or None if missing or older than 24 hours."""
    # Keys are stored lowercase so "Flask" and "flask" share one cache entry.
    # (set_cached_cves below must lowercase the same way.)
    with get_conn() as conn:
        row = conn.execute(
            "SELECT payload, fetched_at FROM cve_cache WHERE query_key = ?",
            (query_key.lower(),),
        ).fetchone()
        if not row or (time.time() - row["fetched_at"] > CACHE_TTL_SECONDS):
            return None
        return json.loads(row["payload"])  # results are stored as JSON text


def set_cached_cves(query_key: str, findings: list[dict]) -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO cve_cache (query_key, payload, fetched_at) VALUES (?, ?, ?) "
            "ON CONFLICT(query_key) DO UPDATE SET payload = excluded.payload, fetched_at = excluded.fetched_at",
            (query_key.lower(), json.dumps(findings), time.time()),
        )


def clear_cache() -> None:
    """The "Clear Cache" button in Settings. Doesn't touch scans, saved CVEs, or notes."""
    with get_conn() as conn:
        conn.execute("DELETE FROM cve_cache")
        conn.execute("DELETE FROM ai_cve_feed")


def get_cached_ai_feed(allow_stale: bool = False) -> dict | None:
    """Return the last AI feed download. allow_stale=True accepts it even if it's old."""
    # There's only ever one feed, stored under the fixed name 'trending_ai'. (The tab is now
    # called "Latest AI CVEs", but I kept the old name here so the existing cache still works.)
    with get_conn() as conn:
        row = conn.execute(
            "SELECT payload, updated_at, fetched_at FROM ai_cve_feed WHERE feed_key = 'trending_ai'"
        ).fetchone()
        if not row:
            return None
        if not allow_stale and (time.time() - row["fetched_at"] > AI_FEED_TTL_SECONDS):
            return None
        return {
            "items": json.loads(row["payload"]),
            "updated_at": row["updated_at"],
            "from_cache": True,
        }


def set_cached_ai_feed(items: list[dict], updated_at: str) -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO ai_cve_feed (feed_key, payload, updated_at, fetched_at) VALUES ('trending_ai', ?, ?, ?) "
            "ON CONFLICT(feed_key) DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at, fetched_at = excluded.fetched_at",
            (json.dumps(items), updated_at, time.time()),
        )


# ---------------------------------------------------------------------------
# Saved watchlist (Saved tab) and hidden feed items
# ---------------------------------------------------------------------------

def list_saved_ai_cves() -> list[dict]:
    """All saved CVEs, most recently saved first, each with its note attached."""
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM saved_ai_cves ORDER BY saved_at DESC").fetchall()
        results = []
        for r in rows:
            item = json.loads(r["payload"])  # the CVE details, stored as JSON
            item["note"] = r["note"]
            item["saved_at"] = r["saved_at"]
            results.append(item)
        return results


def save_ai_cve(item: dict, saved_at: str) -> dict:
    """Add a CVE to Saved (or refresh its details if it's already there)."""
    cve_id = item["cve_id"]
    with get_conn() as conn:
        # Keep any note I already wrote; re-saving shouldn't wipe it.
        existing = conn.execute(
            "SELECT note FROM saved_ai_cves WHERE cve_id = ?", (cve_id,)
        ).fetchone()
        note = existing["note"] if existing else ""
        conn.execute(
            "INSERT INTO saved_ai_cves (cve_id, payload, note, saved_at) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(cve_id) DO UPDATE SET payload = excluded.payload, saved_at = excluded.saved_at",
            (cve_id, json.dumps(item), note, saved_at),
        )
    return {**item, "note": note, "saved_at": saved_at}


def update_ai_cve_note(cve_id: str, note: str) -> bool:
    """Save my note on a saved CVE. Returns False if that CVE isn't saved."""
    with get_conn() as conn:
        cur = conn.execute(
            "UPDATE saved_ai_cves SET note = ? WHERE cve_id = ?",
            (note.strip(), cve_id),
        )
        return cur.rowcount > 0  # rowcount = how many rows were changed


def delete_saved_ai_cve(cve_id: str) -> None:
    with get_conn() as conn:
        conn.execute("DELETE FROM saved_ai_cves WHERE cve_id = ?", (cve_id,))


def clear_saved_ai_cves() -> int:
    """The "Clear all saved" button. Returns how many were removed."""
    with get_conn() as conn:
        return conn.execute("DELETE FROM saved_ai_cves").rowcount


# Hidden CVEs: ones I removed from the AI feed with the x button.
# Hiding only affects the feed view; it never removes anything from Saved by itself.

def list_hidden_ai_cves() -> list[str]:
    with get_conn() as conn:
        return [row["cve_id"] for row in conn.execute("SELECT cve_id FROM hidden_ai_cves")]


def hide_ai_cve(cve_id: str, hidden_at: str) -> None:
    # "DO NOTHING" means hiding something that's already hidden is fine, not an error.
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO hidden_ai_cves (cve_id, hidden_at) VALUES (?, ?) "
            "ON CONFLICT(cve_id) DO NOTHING",
            (cve_id, hidden_at),
        )


def clear_hidden_ai_cves() -> int:
    """The "Clear hidden" button: un-hide everything. Returns how many were un-hidden."""
    with get_conn() as conn:
        return conn.execute("DELETE FROM hidden_ai_cves").rowcount


# ---------------------------------------------------------------------------
# Scans and their findings
# ---------------------------------------------------------------------------

def save_scan(
    target_name: str,
    source_type: str,
    component_count: int,
    findings: list[dict],
    created_at: str,
) -> int:
    """Store a finished scan and all its findings. Returns the new scan's ID number.

    If I add a field to findings, update three places together: the findings table in
    init_db, the INSERT below, and _parse_cve_record in nvd_client.py.
    """
    # Work out the summary numbers shown in Scan History.
    critical = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    kev = sum(1 for f in findings if f["is_kev"])

    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO scans (
                target_name, source_type, component_count,
                finding_count, critical_count, high_count, kev_count, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (target_name, source_type, component_count, len(findings), critical, high, kev, created_at),
        )
        scan_id = cur.lastrowid  # the ID SQLite just gave the new scan
        if scan_id is None:
            raise RuntimeError("SQLite did not return an ID for the saved scan.")
        # executemany = run the same INSERT once per finding, in one go.
        conn.executemany(
            """
            INSERT INTO findings (
                scan_id, component, cve_id, severity, score, cvss_version,
                cwe, is_kev, dismissed, published, description, cisa_action, url
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
            """,
            [
                (
                    scan_id, f["component"], f["cve_id"], f["severity"], f["score"],
                    f["cvss_version"], f.get("cwe", ""), 1 if f["is_kev"] else 0,
                    f["published"], f["description"], f.get("cisa_action", ""), f["url"],
                )
                for f in findings
            ],
        )
        return scan_id


def list_scans(limit: int = 40) -> list[dict]:
    """The newest scans for the Scan History tab (40 at most)."""
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


def get_scan_detail(scan_id: int) -> dict | None:
    """One scan plus all its findings, or None if that scan doesn't exist."""
    with get_conn() as conn:
        scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not scan:
            return None
        # Default order = "highest risk": dismissed last, then KEV first, then highest CVSS.
        # (COALESCE(score, -1) treats a missing score as -1 so those sort last.)
        findings = conn.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY dismissed ASC, is_kev DESC, COALESCE(score, -1) DESC",
            (scan_id,),
        ).fetchall()
        result = dict(scan)
        # SQLite stores true/false as 1/0; turn them back into real True/False for the dashboard.
        result["findings"] = [
            {**dict(f), "is_kev": bool(f["is_kev"]), "dismissed": bool(f["dismissed"])}
            for f in findings
        ]
        return result


def toggle_dismiss_finding(finding_id: int) -> bool | None:
    """Flip a finding between dismissed and active. Returns the new state, or None if not found."""
    with get_conn() as conn:
        row = conn.execute("SELECT dismissed FROM findings WHERE id = ?", (finding_id,)).fetchone()
        if not row:
            return None
        new_val = 0 if row["dismissed"] else 1
        conn.execute("UPDATE findings SET dismissed = ? WHERE id = ?", (new_val, finding_id))
        return bool(new_val)


def delete_scan(scan_id: int) -> None:
    """The x button on a Scan History row. Deletes the scan's findings first, then the scan."""
    with get_conn() as conn:
        conn.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
        conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))


def clear_scans() -> int:
    """The "Clear history" button. Returns how many scans were deleted."""
    with get_conn() as conn:
        conn.execute("DELETE FROM findings")
        return conn.execute("DELETE FROM scans").rowcount
