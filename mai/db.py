# Encrypted local storage (SQLCipher). Everything MAI saves lives in ~/.mai-scanner/mai.db,
# and the encryption key is kept in Windows Credential Manager, never on disk.
# Always pass values through ? placeholders rather than formatting them into SQL.

import json
import os
import secrets
import sqlite3 as plain_sqlite3
import string
import time
from pathlib import Path
from typing import TYPE_CHECKING

# sqlcipher3 has the same API as sqlite3, so type checking uses the standard module.
if TYPE_CHECKING:
    import sqlite3
else:
    from sqlcipher3 import dbapi2 as sqlite3

from mai.secure_storage import (
    DATABASE_KEY_NAME,
    NVD_API_KEY_NAME,
    delete_secret,
    get_secret,
    set_secret,
)

APP_DIR = Path.home() / ".mai-scanner"
APP_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = APP_DIR / "mai.db"
LEGACY_PLAINTEXT_PATH = APP_DIR / "mai.db.plaintext-old"
_DATABASE_KEY: str | None = None
# Unencrypted SQLite files start with this header; encrypted ones don't.
_SQLITE_HEADER = b"SQLite format 3\x00"
# Cache lifetimes: 24h for component lookups, 12h for the AI feed.
CACHE_TTL_SECONDS = 86400
AI_FEED_TTL_SECONDS = 43200


class DatabaseSecurityError(RuntimeError):
    pass


# The key must be 64 hex characters. This also makes it safe to inline into PRAGMA key.
def _validate_database_key(key: str) -> None:
    if len(key) != 64 or any(character not in string.hexdigits for character in key):
        raise DatabaseSecurityError(
            "MAI's database encryption key is invalid. The database was not changed."
        )


def _is_plaintext_database() -> bool:
    if not DB_PATH.exists():
        return False
    if DB_PATH.stat().st_size == 0:
        return True
    with DB_PATH.open("rb") as database_file:
        return database_file.read(len(_SQLITE_HEADER)) == _SQLITE_HEADER


# --- Migrating databases from older, unencrypted versions of MAI ---

# Older versions stored the NVD API key in the settings table.
def _read_legacy_api_key() -> str:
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
        conn.close()


def _remove_legacy_api_key() -> None:
    conn = plain_sqlite3.connect(str(DB_PATH))
    try:
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
        }
        if "settings" in tables:
            conn.execute("DELETE FROM settings WHERE key = ?", ("nvd_api_key",))
        conn.commit()
        checkpoint = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        if checkpoint and checkpoint[0] != 0:
            raise DatabaseSecurityError(
                "MAI could not safely checkpoint its existing database. "
                "Close any other MAI instances and try again; the database was not replaced."
            )
    finally:
        conn.close()


# Overwrites the file with zeros before deleting it so plaintext data doesn't linger on disk.
def _scrub_and_delete(path: Path) -> None:
    if not path.exists():
        return
    size = path.stat().st_size
    with path.open("r+b") as handle:
        remaining = size
        chunk = b"\x00" * 65536
        while remaining > 0:
            step = min(remaining, len(chunk))
            handle.write(chunk[:step])
            remaining -= step
        handle.flush()
        os.fsync(handle.fileno())
    path.unlink()


def _remove_sqlite_sidecars(database_path: Path, scrub: bool = False) -> None:
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = Path(str(database_path) + suffix)
        if sidecar.exists():
            if scrub:
                _scrub_and_delete(sidecar)
            else:
                sidecar.unlink()


# Recovers if MAI was closed partway through _encrypt_existing_database.
def _finish_interrupted_migration() -> None:
    if not LEGACY_PLAINTEXT_PATH.exists():
        return
    if not DB_PATH.exists():
        os.replace(LEGACY_PLAINTEXT_PATH, DB_PATH)
    elif not _is_plaintext_database():
        _scrub_and_delete(LEGACY_PLAINTEXT_PATH)


# Exports the plaintext database into a new encrypted file, verifies it, then swaps it in.
# The original is only removed once the encrypted copy has passed its checks.
def _encrypt_existing_database(key: str) -> None:
    temp_path = DB_PATH.with_name(DB_PATH.name + ".encrypted.tmp")
    if temp_path.exists():
        temp_path.unlink()
    _remove_sqlite_sidecars(temp_path)

    key_literal = f'"x\'{key}\'"'
    try:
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
        with temp_path.open("rb") as encrypted_file:
            if encrypted_file.read(len(_SQLITE_HEADER)) == _SQLITE_HEADER:
                raise DatabaseSecurityError(
                    "MAI's migration output was not encrypted. "
                    "The original database was kept."
                )

        _remove_sqlite_sidecars(DB_PATH, scrub=True)
        os.replace(DB_PATH, LEGACY_PLAINTEXT_PATH)
        os.replace(temp_path, DB_PATH)
        _scrub_and_delete(LEGACY_PLAINTEXT_PATH)
    finally:
        if temp_path.exists():
            temp_path.unlink()


def _migrate_plaintext_database(key: str) -> None:
    legacy_api_key = _read_legacy_api_key()
    saved_api_key = get_secret(NVD_API_KEY_NAME)
    if legacy_api_key:
        if saved_api_key is None:
            set_secret(NVD_API_KEY_NAME, legacy_api_key)
        elif saved_api_key != legacy_api_key:
            raise DatabaseSecurityError(
                "A different NVD API key already exists in Windows Credential Manager. "
                "MAI left the existing database unchanged."
            )

    _remove_legacy_api_key()
    _encrypt_existing_database(key)


# --- Connection and schema ---

# A wrong key only fails on the first read, so the test query is what actually unlocks the file.
def get_conn() -> sqlite3.Connection:
    if _DATABASE_KEY is None:
        raise DatabaseSecurityError("MAI's encrypted database has not been initialized.")
    key_literal = f'"x\'{_DATABASE_KEY}\'"'
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    try:
        conn.execute(f"PRAGMA key = {key_literal}")
        conn.execute("PRAGMA cipher_compatibility = 4")
        conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone()
    except sqlite3.DatabaseError as exc:
        conn.close()
        raise DatabaseSecurityError(
            "MAI could not unlock its encrypted database. Check that the Windows "
            "account and Credential Manager entry used by MAI are available. "
            "Your database was not replaced."
        ) from exc
    conn.row_factory = sqlite3.Row
    return conn


# Runs once at startup: loads or creates the key, migrates old databases and creates tables.
# When adding a column to an existing table, also add an ALTER TABLE to the list below.
def init_db() -> None:
    global _DATABASE_KEY

    _finish_interrupted_migration()
    key = get_secret(DATABASE_KEY_NAME)
    if key is None:
        if DB_PATH.exists() and not _is_plaintext_database():
            raise DatabaseSecurityError(
                "MAI found an encrypted database but its key is missing from Windows "
                "Credential Manager. It will not create a replacement database."
            )
        key = secrets.token_hex(32)
        set_secret(DATABASE_KEY_NAME, key)
    _validate_database_key(key)

    if _is_plaintext_database():
        _migrate_plaintext_database(key)
    _DATABASE_KEY = key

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
        # Columns added after the first release. The error just means they already exist.
        for stmt in (
            "ALTER TABLE findings ADD COLUMN cwe TEXT DEFAULT ''",
            "ALTER TABLE findings ADD COLUMN dismissed INTEGER NOT NULL DEFAULT 0",
        ):
            try:
                conn.execute(stmt)
            except sqlite3.OperationalError:
                pass


# --- Settings ---

# The NVD API key lives in Credential Manager, not in the settings table.
def get_setting(key: str, default: str = "") -> str:
    if key == "nvd_api_key":
        return get_secret(NVD_API_KEY_NAME) or default
    with get_conn() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default


def set_setting(key: str, value: str) -> None:
    if key == "nvd_api_key":
        normalized_value = value.strip()
        if normalized_value:
            set_secret(NVD_API_KEY_NAME, normalized_value)
        else:
            delete_secret(NVD_API_KEY_NAME)
        with get_conn() as conn:
            conn.execute("DELETE FROM settings WHERE key = ?", (key,))
        return

    with get_conn() as conn:
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value.strip()),
        )


# --- NVD caches ---

# Keys are lowercased so lookups are case-insensitive.
def get_cached_cves(query_key: str) -> list[dict] | None:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT payload, fetched_at FROM cve_cache WHERE query_key = ?",
            (query_key.lower(),),
        ).fetchone()
        if not row or (time.time() - row["fetched_at"] > CACHE_TTL_SECONDS):
            return None
        return json.loads(row["payload"])


def set_cached_cves(query_key: str, findings: list[dict]) -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO cve_cache (query_key, payload, fetched_at) VALUES (?, ?, ?) "
            "ON CONFLICT(query_key) DO UPDATE SET payload = excluded.payload, fetched_at = excluded.fetched_at",
            (query_key.lower(), json.dumps(findings), time.time()),
        )


def clear_cache() -> None:
    with get_conn() as conn:
        conn.execute("DELETE FROM cve_cache")
        conn.execute("DELETE FROM ai_cve_feed")


# allow_stale returns an expired feed too (used in offline mode).
def get_cached_ai_feed(allow_stale: bool = False) -> dict | None:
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


# --- Saved watchlist and hidden feed items ---
def list_saved_ai_cves() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM saved_ai_cves ORDER BY saved_at DESC").fetchall()
        results = []
        for r in rows:
            item = json.loads(r["payload"])
            item["note"] = r["note"]
            item["saved_at"] = r["saved_at"]
            results.append(item)
        return results


# Re-saving a CVE keeps its existing note.
def save_ai_cve(item: dict, saved_at: str) -> dict:
    cve_id = item["cve_id"]
    with get_conn() as conn:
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
    with get_conn() as conn:
        cur = conn.execute(
            "UPDATE saved_ai_cves SET note = ? WHERE cve_id = ?",
            (note.strip(), cve_id),
        )
        return cur.rowcount > 0


def delete_saved_ai_cve(cve_id: str) -> None:
    with get_conn() as conn:
        conn.execute("DELETE FROM saved_ai_cves WHERE cve_id = ?", (cve_id,))


def clear_saved_ai_cves() -> int:
    with get_conn() as conn:
        return conn.execute("DELETE FROM saved_ai_cves").rowcount


def list_hidden_ai_cves() -> list[str]:
    with get_conn() as conn:
        return [row["cve_id"] for row in conn.execute("SELECT cve_id FROM hidden_ai_cves")]


def hide_ai_cve(cve_id: str, hidden_at: str) -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO hidden_ai_cves (cve_id, hidden_at) VALUES (?, ?) "
            "ON CONFLICT(cve_id) DO NOTHING",
            (cve_id, hidden_at),
        )


def clear_hidden_ai_cves() -> int:
    with get_conn() as conn:
        return conn.execute("DELETE FROM hidden_ai_cves").rowcount


# --- Scans and findings ---
def save_scan(
    target_name: str,
    source_type: str,
    component_count: int,
    findings: list[dict],
    created_at: str,
) -> int:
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
        scan_id = cur.lastrowid
        if scan_id is None:
            raise RuntimeError("SQLite did not return an ID for the saved scan.")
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
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


# Findings come back highest risk first: dismissed last, then KEV, then CVSS score.
def get_scan_detail(scan_id: int) -> dict | None:
    with get_conn() as conn:
        scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not scan:
            return None
        findings = conn.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY dismissed ASC, is_kev DESC, COALESCE(score, -1) DESC",
            (scan_id,),
        ).fetchall()
        result = dict(scan)
        result["findings"] = [
            {**dict(f), "is_kev": bool(f["is_kev"]), "dismissed": bool(f["dismissed"])}
            for f in findings
        ]
        return result


def toggle_dismiss_finding(finding_id: int) -> bool | None:
    with get_conn() as conn:
        row = conn.execute("SELECT dismissed FROM findings WHERE id = ?", (finding_id,)).fetchone()
        if not row:
            return None
        new_val = 0 if row["dismissed"] else 1
        conn.execute("UPDATE findings SET dismissed = ? WHERE id = ?", (new_val, finding_id))
        return bool(new_val)


def delete_scan(scan_id: int) -> None:
    with get_conn() as conn:
        conn.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
        conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))


def clear_scans() -> int:
    with get_conn() as conn:
        conn.execute("DELETE FROM findings")
        return conn.execute("DELETE FROM scans").rowcount
