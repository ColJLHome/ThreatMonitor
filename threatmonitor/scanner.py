"""Runs all enabled sources against the active software list."""
from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timedelta, timezone

from .db import get_conn, get_settings, now_iso
from .matching import Target
from .notifier import notify_new_findings
from .scrapers import SCRAPERS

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
        return _run(trigger, source_ids)
    finally:
        _scan_lock.release()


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

    lookback = int(settings.get("lookback_days") or 7)
    since = datetime.now(timezone.utc) - timedelta(days=lookback)
    summary = {"sources": {}, "new": 0}

    for source in sources:
        name = source["name"]
        if not targets:
            summary["sources"][name] = "no software to watch"
            continue
        kind = SCRAPERS.get(source["kind"])
        started = time.monotonic()
        try:
            if not kind:
                raise ValueError(f"Unknown source type '{source['kind']}'")
            items = kind[1](source, targets, since, settings)
            new = 0
            with get_conn() as conn:
                for item in items:
                    cur = conn.execute(
                        """INSERT OR IGNORE INTO findings
                           (software_id, source_id, title, url, summary, cve_id, severity, cvss,
                            matched_term, published_at, found_at)
                           VALUES (:software_id, :source_id, :title, :url, :summary, :cve_id, :severity, :cvss,
                                   :matched_term, :published_at, :found_at)""",
                        {**item, "source_id": source["id"], "found_at": now_iso()},
                    )
                    new += cur.rowcount
                msg = f"{len(items)} match{'es' if len(items) != 1 else ''}, {new} new ({time.monotonic() - started:.1f}s)"
                conn.execute(
                    "UPDATE sources SET last_run_at=?, last_status='ok', last_message=? WHERE id=?",
                    (now_iso(), msg, source["id"]),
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
                    last = conn.execute("SELECT started_at FROM runs ORDER BY id DESC LIMIT 1").fetchone()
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
