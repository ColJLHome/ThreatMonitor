"""Runs all enabled sources against the active software list."""
from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timedelta, timezone

import requests

from .db import get_conn, get_settings, now_iso
from .matching import Target
from .notifier import notify_new_findings
from .scrapers import SCRAPERS, configure_network

log = logging.getLogger(__name__)

_scan_lock = threading.Lock()


def scan_in_progress() -> bool:
    return _scan_lock.locked()


def run_scan(trigger: str = "schedule", source_ids: list[int] | None = None) -> dict | None:
    """Scan sources and store new findings. Returns a summary, or None if a scan is already running."""
    if not _scan_lock.acquire(blocking=False):
        log.info("Scan already in progress; skipping")
        return None
    try:
        summary = _run(trigger, source_ids)
    finally:
        _scan_lock.release()
    if summary["timed_out"] and trigger != "retry":
        _schedule_retry(summary["timed_out"], attempt=1)
    return summary


RETRY_KINDS = {"nvd"}   # sources re-checked on their own when they time out
RETRY_DELAY = 60        # seconds
MAX_RETRIES = 3


def _schedule_retry(source_ids: list[int], attempt: int) -> None:
    """Re-check sources that timed out, after RETRY_DELAY seconds, up to MAX_RETRIES times."""
    with get_conn() as conn:
        conn.executemany(
            "UPDATE sources SET last_message = last_message || ? WHERE id=?",
            [(f" Retrying in a minute (attempt {attempt} of {MAX_RETRIES}).", sid) for sid in source_ids],
        )

    def fire():
        summary = run_scan("retry", source_ids)
        if summary is None:  # another scan is running; wait for it and try again
            _schedule_retry(source_ids, attempt)
        elif summary["timed_out"] and attempt < MAX_RETRIES:
            _schedule_retry(summary["timed_out"], attempt + 1)

    log.info("Retrying source(s) %s in %ss (attempt %s of %s)", source_ids, RETRY_DELAY, attempt, MAX_RETRIES)
    timer = threading.Timer(RETRY_DELAY, fire)
    timer.daemon = True
    timer.start()


SEARCH_KINDS = {"nvd", "hn_search"}  # these query per search term, so need software to search for


def _store_articles(conn, source_id: int, articles: list[dict]) -> int:
    """Upsert downloaded articles into the cache. Returns how many were not cached before."""
    ts, new = now_iso(), 0
    for a in articles:
        row = conn.execute("SELECT id FROM articles WHERE source_id=? AND url=?", (source_id, a["url"])).fetchone()
        if row:
            conn.execute(
                """UPDATE articles SET title=:title, summary=:summary, content=:content, author=:author,
                       cve_id=:cve_id, cvss=:cvss, severity=:severity, extra=:extra,
                       published_at=COALESCE(:published_at, published_at), last_seen_at=:ts WHERE id=:id""",
                {**a, "ts": ts, "id": row["id"]},
            )
            a["id"] = row["id"]
        else:
            a["id"] = conn.execute(
                """INSERT INTO articles(source_id, url, title, summary, content, author, cve_id, cvss, severity,
                       extra, published_at, fetched_at, last_seen_at)
                   VALUES (:source_id, :url, :title, :summary, :content, :author, :cve_id, :cvss, :severity,
                       :extra, :published_at, :ts, :ts)""",
                {**a, "source_id": source_id, "ts": ts},
            ).lastrowid
            new += 1
    return new


def _store_findings(conn, source_id: int, result, targets: list[Target], since: datetime) -> int:
    """Create findings for matched articles. Returns how many findings are new."""
    pairs: list[tuple[dict, int, str]] = []
    if result.rematch:
        # Match every cached article in the look-back window, so newly added software
        # is checked against what was already downloaded.
        rows = conn.execute(
            "SELECT * FROM articles WHERE source_id=? AND COALESCE(published_at, fetched_at) >= ?",
            (source_id, since.isoformat()),
        ).fetchall()
        for row in rows:
            text = f"{row['title']} {row['content'] or row['summary']}"
            for target in targets:
                term = target.match(text)
                if term:
                    pairs.append((dict(row), target.id, term))
    else:
        pairs = [(a, tid, term) for a in result.articles for tid, term in a["matches"]]

    new, ts = 0, now_iso()
    for a, target_id, term in pairs:
        cur = conn.execute(
            """INSERT OR IGNORE INTO findings
               (software_id, source_id, article_id, title, url, summary, cve_id, severity, cvss,
                matched_term, published_at, found_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (target_id, source_id, a["id"], a["title"], a["url"], a["summary"], a["cve_id"], a["severity"],
             a["cvss"], term, a["published_at"], ts),
        )
        if cur.rowcount:
            new += 1
        else:  # already known: link findings created before articles were cached
            conn.execute("UPDATE findings SET article_id=? WHERE software_id=? AND url=? AND article_id IS NULL",
                         (a["id"], target_id, a["url"]))
    return new


def _prune(conn, retention_days: int) -> int:
    if retention_days <= 0:
        return 0
    cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
    return conn.execute(
        "DELETE FROM articles WHERE last_seen_at < ? AND COALESCE(published_at, fetched_at) < ?", (cutoff, cutoff)
    ).rowcount


def _run(trigger: str, source_ids: list[int] | None) -> dict:
    with get_conn() as conn:
        settings = get_settings(conn)
        run_id = conn.execute("INSERT INTO runs(started_at, trigger) VALUES (?,?)", (now_iso(), trigger)).lastrowid
        targets = [Target.from_row(r) for r in conn.execute("SELECT * FROM software WHERE active=1")]
        query = "SELECT * FROM sources WHERE enabled=1"
        params: list = []
        if source_ids:
            query = f"SELECT * FROM sources WHERE id IN ({','.join('?' * len(source_ids))})"
            params = list(source_ids)
        sources = conn.execute(query, params).fetchall()

    configure_network(settings)
    lookback = int(settings.get("lookback_days") or 7)
    since = datetime.now(timezone.utc) - timedelta(days=lookback)
    summary = {"sources": {}, "new": 0, "timed_out": []}

    for source in sources:
        name = source["name"]
        kind = SCRAPERS.get(source["kind"])
        started = time.monotonic()
        try:
            if not kind:
                raise ValueError(f"Unknown source type '{source['kind']}'")
            if not targets and source["kind"] in SEARCH_KINDS:
                summary["sources"][name] = "skipped: no software to search for"
                continue
            result = kind[1](source, targets, since, settings)
            with get_conn() as conn:
                cached_new = _store_articles(conn, source["id"], result.articles)
                new = _store_findings(conn, source["id"], result, targets, since)
                fetched = "not changed since last check" if result.not_modified else (
                    f"{len(result.articles)} item{'s' if len(result.articles) != 1 else ''} downloaded, "
                    f"{cached_new} not seen before")
                msg = f"{fetched}; {new} new finding{'s' if new != 1 else ''} ({time.monotonic() - started:.1f}s)"
                conn.execute(
                    "UPDATE sources SET last_run_at=?, last_status='ok', last_message=?, etag=?, last_modified=?"
                    " WHERE id=?",
                    (now_iso(), msg, result.etag, result.last_modified, source["id"]),
                )
            summary["new"] += new
            summary["sources"][name] = msg
        except Exception as exc:  # noqa: BLE001 - one bad source must not stop the rest
            log.exception("Source %s failed", name)
            with get_conn() as conn:
                conn.execute(
                    "UPDATE sources SET last_run_at=?, last_status='error', last_message=? WHERE id=?",
                    (now_iso(), str(exc)[:500], source["id"]),
                )
            summary["sources"][name] = f"error: {exc}"
            if source["kind"] in RETRY_KINDS and isinstance(exc, (requests.Timeout, requests.ConnectionError)):
                summary["timed_out"].append(source["id"])

    with get_conn() as conn:
        summary["pruned"] = _prune(conn, int(settings.get("cache_retention_days") or 90))
    with get_conn() as conn:
        summary["notifications"] = notify_new_findings(conn)
        conn.execute("UPDATE runs SET finished_at=?, new_findings=? WHERE id=?", (now_iso(), summary["new"], run_id))
    log.info("Scan finished: %s", summary)
    return summary


def start_background_scan(trigger: str = "manual", source_ids: list[int] | None = None) -> bool:
    if scan_in_progress():
        return False
    threading.Thread(target=run_scan, args=(trigger, source_ids), daemon=True).start()
    return True


class Scheduler(threading.Thread):
    """Runs a scan whenever the configured interval has elapsed since the last one started."""

    def __init__(self):
        super().__init__(daemon=True, name="threatmonitor-scheduler")
        self._stop = threading.Event()

    def stop(self):
        self._stop.set()

    def run(self):
        self._stop.wait(5)  # let the web server come up first
        while not self._stop.is_set():
            try:
                with get_conn() as conn:
                    interval = int(get_settings(conn).get("scan_interval_minutes") or 60)
                    last = conn.execute("SELECT started_at FROM runs WHERE trigger != 'retry' ORDER BY id DESC LIMIT 1").fetchone()
                due = True
                if interval <= 0:
                    due = False
                elif last:
                    last_dt = datetime.fromisoformat(last["started_at"])
                    due = datetime.now(timezone.utc) - last_dt >= timedelta(minutes=interval)
                if due:
                    run_scan("schedule")
            except Exception:  # noqa: BLE001
                log.exception("Scheduler tick failed")
            self._stop.wait(30)
