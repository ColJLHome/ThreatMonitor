"""SQLite storage for ThreatMonitor."""
from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(os.environ.get("THREATMONITOR_DB", Path(__file__).resolve().parent.parent / "threatmonitor.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS software (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE COLLATE NOCASE,
    vendor      TEXT NOT NULL DEFAULT '',
    keywords    TEXT NOT NULL DEFAULT '',      -- extra comma-separated search terms / aliases
    notes       TEXT NOT NULL DEFAULT '',
    active      INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS owners (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    email       TEXT NOT NULL UNIQUE COLLATE NOCASE,
    active      INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS software_owners (
    software_id INTEGER NOT NULL REFERENCES software(id) ON DELETE CASCADE,
    owner_id    INTEGER NOT NULL REFERENCES owners(id) ON DELETE CASCADE,
    PRIMARY KEY (software_id, owner_id)
);

CREATE TABLE IF NOT EXISTS sources (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL UNIQUE COLLATE NOCASE,
    kind         TEXT NOT NULL,                -- rss | nvd | cisa_kev | hn_search
    url          TEXT NOT NULL,
    enabled      INTEGER NOT NULL DEFAULT 1,
    last_run_at  TEXT,
    last_status  TEXT,                         -- ok | error
    last_message TEXT,
    created_at   TEXT NOT NULL
);

-- Everything downloaded from a source, matched or not. Findings point back here.
CREATE TABLE IF NOT EXISTS articles (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id    INTEGER NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    url          TEXT NOT NULL,
    title        TEXT NOT NULL,
    summary      TEXT NOT NULL DEFAULT '',
    content      TEXT NOT NULL DEFAULT '',     -- full cleaned text, used for matching
    author       TEXT,
    cve_id       TEXT,
    cvss         REAL,
    severity     TEXT,
    extra        TEXT,                         -- JSON of source-specific fields
    published_at TEXT,
    fetched_at   TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    UNIQUE (source_id, url)
);
CREATE INDEX IF NOT EXISTS idx_articles_when ON articles(COALESCE(published_at, fetched_at) DESC);

CREATE TABLE IF NOT EXISTS findings (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    software_id  INTEGER NOT NULL REFERENCES software(id) ON DELETE CASCADE,
    source_id    INTEGER REFERENCES sources(id) ON DELETE SET NULL,
    title        TEXT NOT NULL,
    url          TEXT NOT NULL,
    summary      TEXT NOT NULL DEFAULT '',
    cve_id       TEXT,
    severity     TEXT,                         -- critical | high | medium | low | NULL
    cvss         REAL,
    matched_term TEXT,
    published_at TEXT,
    found_at     TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'new',  -- new | acknowledged | dismissed
    notified_at  TEXT,
    UNIQUE (software_id, url)
);
CREATE INDEX IF NOT EXISTS idx_findings_found ON findings(found_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);

CREATE TABLE IF NOT EXISTS notifications (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id    INTEGER REFERENCES owners(id) ON DELETE SET NULL,
    recipient   TEXT NOT NULL,
    subject     TEXT NOT NULL,
    body        TEXT NOT NULL,
    finding_count INTEGER NOT NULL DEFAULT 0,
    status      TEXT NOT NULL,                 -- sent | logged | error
    error       TEXT,
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at  TEXT NOT NULL,
    finished_at TEXT,
    new_findings INTEGER NOT NULL DEFAULT 0,
    trigger     TEXT NOT NULL DEFAULT 'schedule'
);

-- Recent outgoing HTTP requests, for the Diagnostics page. Trimmed to the newest few hundred.
CREATE TABLE IF NOT EXISTS network_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    at          TEXT NOT NULL,
    method      TEXT NOT NULL,
    url         TEXT NOT NULL,
    route       TEXT NOT NULL,                 -- direct | proxy host:port | ...
    status      INTEGER,                       -- HTTP status, NULL when the request failed
    error       TEXT,
    duration_ms INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

DEFAULT_SOURCES = [
    ("The Hacker News", "rss", "https://feeds.feedburner.com/TheHackersNews"),
    ("BleepingComputer", "rss", "https://www.bleepingcomputer.com/feed/"),
    ("Krebs on Security", "rss", "https://krebsonsecurity.com/feed/"),
    ("NVD CVE database", "nvd", "https://services.nvd.nist.gov/rest/json/cves/2.0"),
    ("CISA Known Exploited Vulnerabilities", "cisa_kev",
     "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"),
    ("Hacker News (Y Combinator)", "hn_search", "https://hn.algolia.com/api/v1/search_by_date"),
]

DEFAULT_SETTINGS = {
    "scan_interval_minutes": "60",
    "lookback_days": "7",
    "nvd_api_key": "",
    "nvd_vendor_search": "1",
    "smtp_host": "",
    "smtp_port": "587",
    "smtp_username": "",
    "smtp_password": "",
    "smtp_from": "",
    "smtp_starttls": "1",
    "notify_enabled": "1",
    "cache_retention_days": "90",
    "proxy_mode": "system",          # system | manual | none
    "proxy_url": "",
    "proxy_username": "",
    "proxy_password": "",
    "proxy_no_proxy": "",
    "proxy_ca_bundle": "",
}


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


@contextmanager
def get_conn():
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _add_column(conn: sqlite3.Connection, table: str, column: str, decl: str) -> None:
    if column not in {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(SCHEMA)
        # Migrations for databases created by earlier versions.
        _add_column(conn, "sources", "etag", "TEXT")
        _add_column(conn, "sources", "last_modified", "TEXT")
        _add_column(conn, "findings", "article_id", "INTEGER REFERENCES articles(id) ON DELETE SET NULL")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_article ON findings(article_id)")
        seeded = conn.execute("SELECT value FROM settings WHERE key='sources_seeded'").fetchone()
        if not seeded:
            for name, kind, url in DEFAULT_SOURCES:
                conn.execute(
                    "INSERT OR IGNORE INTO sources(name, kind, url, created_at) VALUES (?,?,?,?)",
                    (name, kind, url, now_iso()),
                )
            conn.execute("INSERT INTO settings(key, value) VALUES ('sources_seeded','1')")
        for key, value in DEFAULT_SETTINGS.items():
            conn.execute("INSERT OR IGNORE INTO settings(key, value) VALUES (?,?)", (key, value))


def get_settings(conn: sqlite3.Connection) -> dict[str, str]:
    return {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM settings")}


def set_setting(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO settings(key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, value),
    )
