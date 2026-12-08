"""Email owners about new findings for the software they own."""
from __future__ import annotations

import logging
import smtplib
from collections import defaultdict
from email.message import EmailMessage

from .db import get_settings, now_iso

log = logging.getLogger(__name__)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, None: 4}
MAX_ITEMS_PER_EMAIL = 40


def smtp_configured(settings: dict) -> bool:
    return bool(settings.get("smtp_host") and settings.get("smtp_from"))


def send_email(settings: dict, to: str, subject: str, body: str) -> None:
    msg = EmailMessage()
    msg["From"] = settings["smtp_from"]
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)
    port = int(settings.get("smtp_port") or 587)
    if port == 465:
        server = smtplib.SMTP_SSL(settings["smtp_host"], port, timeout=30)
    else:
        server = smtplib.SMTP(settings["smtp_host"], port, timeout=30)
    with server:
        if port != 465 and settings.get("smtp_starttls") == "1":
            server.starttls()
        if settings.get("smtp_username"):
            server.login(settings["smtp_username"], settings.get("smtp_password", ""))
        server.send_message(msg)


def compose(owner_name: str, findings: list) -> tuple[str, str]:
    findings = sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f["severity"], 4), f["software_name"]))
    software = sorted({f["software_name"] for f in findings})
    subject = f"[ThreatMonitor] {len(findings)} new security item{'s' if len(findings) != 1 else ''} for " + (
        ", ".join(software[:3]) + (f" and {len(software) - 3} more" if len(software) > 3 else "")
    )
    lines = [f"Hi {owner_name},", "",
             f"ThreatMonitor found {len(findings)} new item(s) about software you own.", ""]
    shown = findings[:MAX_ITEMS_PER_EMAIL]
    if len(findings) > len(shown):
        lines += [f"The {len(shown)} most severe are listed below. Open ThreatMonitor to see the other "
                  f"{len(findings) - len(shown)}.", ""]
    by_sw = defaultdict(list)
    for f in shown:
        by_sw[f["software_name"]].append(f)
    for name in software:
        if not by_sw[name]:
            continue
        lines.append(name)
        lines.append("=" * len(name))
        for f in by_sw[name]:
            sev = f" [{f['severity'].upper()}{' ' + str(f['cvss']) if f['cvss'] else ''}]" if f["severity"] else ""
            lines.append(f"-{sev} {f['title']}")
            lines.append(f"  Source: {f['source_name'] or 'unknown'}")
            lines.append(f"  {f['url']}")
            if f["summary"]:
                lines.append(f"  {f['summary'][:300]}")
            lines.append("")
    lines.append("You are receiving this because you are listed as an owner in ThreatMonitor.")
    return subject, "\n".join(lines)


def notify_new_findings(conn) -> dict:
    """Send one digest per owner for findings not yet notified. Returns counts."""
    settings = get_settings(conn)
    if settings.get("notify_enabled") != "1":
        return {"emails": 0, "logged": 0, "errors": 0, "skipped": True}

    rows = conn.execute(
        """
        SELECT f.*, s.name AS software_name, src.name AS source_name,
               o.id AS owner_id, o.name AS owner_name, o.email AS owner_email
        FROM findings f
        JOIN software s ON s.id = f.software_id
        JOIN software_owners so ON so.software_id = s.id
        JOIN owners o ON o.id = so.owner_id AND o.active = 1
        LEFT JOIN sources src ON src.id = f.source_id
        WHERE f.notified_at IS NULL AND f.status = 'new'
        """
    ).fetchall()

    by_owner: dict[int, list] = defaultdict(list)
    owner_info = {}
    for r in rows:
        by_owner[r["owner_id"]].append(r)
        owner_info[r["owner_id"]] = (r["owner_name"], r["owner_email"])

    can_send = smtp_configured(settings)
    counts = {"emails": 0, "logged": 0, "errors": 0, "skipped": False}
    notified_ids: set[int] = set()
    failed_ids: set[int] = set()
    for owner_id, items in by_owner.items():
        name, email = owner_info[owner_id]
        subject, body = compose(name, items)
        status, error = "logged", None
        if can_send:
            try:
                send_email(settings, email, subject, body)
                status = "sent"
                counts["emails"] += 1
            except Exception as exc:  # noqa: BLE001
                status, error = "error", str(exc)
                counts["errors"] += 1
                log.warning("Email to %s failed: %s", email, exc)
        else:
            counts["logged"] += 1
        conn.execute(
            "INSERT INTO notifications(owner_id, recipient, subject, body, finding_count, status, error, created_at)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (owner_id, email, subject, body, len(items), status, error, now_iso()),
        )
        ids = {i["id"] for i in items}
        (failed_ids if status == "error" else notified_ids).update(ids)

    # Retry next time anything that failed for at least one owner.
    done = notified_ids - failed_ids
    ts = now_iso()
    conn.executemany("UPDATE findings SET notified_at=? WHERE id=?", [(ts, i) for i in done])
    return counts
