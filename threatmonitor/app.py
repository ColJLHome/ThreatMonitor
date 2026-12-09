"""FastAPI web front end for ThreatMonitor."""
from __future__ import annotations

import json
import logging
import os
import sqlite3
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote, urlencode

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import SYSTEM_CERTS, diagnostics, scanner, scrapers
from .db import get_conn, get_settings, init_db, now_iso, set_setting
from .notifier import send_email, smtp_configured
from .scrapers import SCRAPERS

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

BASE = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=BASE / "templates")
SEVERITIES = ["critical", "high", "medium", "low"]
STATUSES = ["new", "acknowledged", "dismissed"]


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    sched = None
    if os.environ.get("THREATMONITOR_NO_SCHEDULER") != "1":
        sched = scanner.Scheduler()
        sched.start()
    yield
    if sched:
        sched.stop()


app = FastAPI(title="ThreatMonitor", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")


# --------------------------------------------------------------------------- helpers


def parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def ago(value: str | None) -> str:
    dt = parse_dt(value)
    if not dt:
        return "never"
    secs = int((datetime.now(timezone.utc) - dt).total_seconds())
    if secs < 60:
        return "just now"
    if secs < 3600:
        return f"{secs // 60} min ago"
    if secs < 86400:
        return f"{secs // 3600} h ago"
    days = secs // 86400
    return "yesterday" if days == 1 else f"{days} days ago"


def day_label(value: str | None) -> str:
    dt = parse_dt(value)
    if not dt:
        return "Undated"
    today = datetime.now(timezone.utc).date()
    d = dt.date()
    if d == today:
        return "Today"
    if d == today - timedelta(days=1):
        return "Yesterday"
    return dt.strftime("%A %d %B %Y").replace(" 0", " ")


def short_date(value: str | None) -> str:
    dt = parse_dt(value)
    return dt.strftime("%d %b %Y, %H:%M UTC") if dt else ""


templates.env.filters["ago"] = ago
templates.env.filters["day_label"] = day_label
templates.env.filters["short_date"] = short_date
templates.env.globals["source_kinds"] = {k: v[0] for k, v in SCRAPERS.items()}


def render(request: Request, name: str, **ctx) -> HTMLResponse:
    ctx.setdefault("flash", request.query_params.get("flash"))
    ctx.setdefault("flash_kind", request.query_params.get("kind", "ok"))
    ctx["scanning"] = scanner.scan_in_progress()
    ctx["nav"] = name.split(".")[0].split("_")[0]
    return templates.TemplateResponse(request, name, ctx)


def redirect(path: str, flash: str | None = None, kind: str = "ok", **params) -> RedirectResponse:
    q = {k: v for k, v in params.items() if v not in (None, "")}
    if flash:
        q["flash"] = flash
        q["kind"] = kind
    return RedirectResponse(path + (("?" + urlencode(q)) if q else ""), status_code=303)


def clean_keywords(raw: str) -> str:
    parts = [p.strip() for p in raw.replace("\n", ",").split(",")]
    seen, out = set(), []
    for p in parts:
        if p and p.lower() not in seen:
            seen.add(p.lower())
            out.append(p)
    return ", ".join(out)


# --------------------------------------------------------------------------- findings


def _parse_score(raw: str) -> float | None:
    """A CVSS threshold from the query string, or None if blank or not a score between 0 and 10."""
    try:
        score = round(float(raw), 1)
    except (TypeError, ValueError):
        return None
    return score if 0 < score <= 10 else None


def _finding_filters(status: str, software: str, severity: str, source: str, q: str,
                     score: float | None, below: float | None = None) -> tuple[list[str], list]:
    """SQL conditions (on alias f) for the Findings page filters; shared by the list and bulk actions."""
    where, params = [], []
    if status in STATUSES:
        where.append("f.status = ?")
        params.append(status)
    if software.isdigit():
        where.append("f.software_id = ?")
        params.append(int(software))
    if severity in SEVERITIES:
        where.append("f.severity = ?")
        params.append(severity)
    elif severity == "none":
        where.append("f.severity IS NULL")
    if source.isdigit():
        where.append("f.source_id = ?")
        params.append(int(source))
    if q.strip():
        where.append("(f.title LIKE ? OR f.summary LIKE ? OR f.cve_id LIKE ?)")
        params += [f"%{q.strip()}%"] * 3
    if score is not None:
        where.append("f.cvss >= ?")
        params.append(score)
    if below is not None:
        where.append("f.cvss < ?")
        params.append(below)
    return where, params


@app.get("/", response_class=HTMLResponse)
def findings_page(request: Request, status: str = "new", software: str = "", severity: str = "",
                  source: str = "", q: str = "", min_score: str = "", max_score: str = ""):
    score, below = _parse_score(min_score), _parse_score(max_score)
    min_score = "" if score is None else f"{score:g}"
    max_score = "" if below is None else f"{below:g}"
    where, params = _finding_filters(status, software, severity, source, q, score, below)
    clause = ("WHERE " + " AND ".join(where)) if where else ""

    with get_conn() as conn:
        rows = conn.execute(
            f"""SELECT f.*, s.name AS software_name, src.name AS source_name,
                       COALESCE(f.published_at, f.found_at) AS sort_at
                FROM findings f
                JOIN software s ON s.id = f.software_id
                LEFT JOIN sources src ON src.id = f.source_id
                {clause}
                ORDER BY sort_at DESC LIMIT 300""",
            params,
        ).fetchall()
        software_list = conn.execute("SELECT id, name FROM software ORDER BY name").fetchall()
        sources = conn.execute("SELECT id, name FROM sources ORDER BY name").fetchall()
        counts = {r["status"]: r["n"] for r in conn.execute("SELECT status, COUNT(*) n FROM findings GROUP BY status")}
        week_ago = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()
        week = conn.execute(
            "SELECT COUNT(*) n, COUNT(DISTINCT software_id) sw FROM findings "
            "WHERE status='new' AND COALESCE(published_at, found_at) >= ?", (week_ago,),
        ).fetchone()
        start = (datetime.now(timezone.utc) - timedelta(days=29)).date()
        # The chart follows the same filters as the list below it, over the last 30 days.
        hist_where = where + ["COALESCE(f.published_at, f.found_at) >= ?"]
        hist_rows = conn.execute(
            "SELECT substr(COALESCE(f.published_at, f.found_at),1,10) d, COALESCE(f.severity,'none') sev, "
            f"COUNT(*) n FROM findings f WHERE {' AND '.join(hist_where)} GROUP BY d, sev",
            params + [start.isoformat()],
        ).fetchall()
        last_run = conn.execute("SELECT * FROM runs WHERE finished_at IS NOT NULL ORDER BY id DESC LIMIT 1").fetchone()
        n_software = conn.execute("SELECT COUNT(*) FROM software WHERE active=1").fetchone()[0]

    days = []
    by_day: dict[str, dict] = {}
    for r in hist_rows:
        by_day.setdefault(r["d"], {})[r["sev"]] = r["n"]
    for i in range(30):
        d = start + timedelta(days=i)
        sev = by_day.get(d.isoformat(), {})
        days.append({"date": d, "total": sum(sev.values()), "sev": sev})
    peak = max([d["total"] for d in days] + [1])

    groups: list[tuple[str, list]] = []
    for r in rows:
        label = day_label(r["sort_at"])
        if not groups or groups[-1][0] != label:
            groups.append((label, []))
        groups[-1][1].append(r)

    filters = {"status": status, "software": software, "severity": severity, "source": source, "q": q,
               "min_score": min_score, "max_score": max_score}
    return render(request, "findings.html", groups=groups, total=len(rows), software_list=software_list,
                  sources=sources, counts=counts, week=week, days=days, peak=peak, filters=filters,
                  last_run=last_run, n_software=n_software, severities=SEVERITIES)


@app.post("/findings/{finding_id}/status")
def set_finding_status(finding_id: int, status: str = Form(...), back: str = Form("/")):
    if status in STATUSES:
        with get_conn() as conn:
            conn.execute("UPDATE findings SET status=? WHERE id=?", (status, finding_id))
    return RedirectResponse(back if back.startswith("/") else "/", status_code=303)


@app.post("/findings/acknowledge-all")
def acknowledge_all(software: str = Form(""), severity: str = Form(""), source: str = Form(""),
                    q: str = Form(""), min_score: str = Form(""), max_score: str = Form("")):
    """Acknowledge every new finding that matches the Findings page filters currently applied."""
    where, params = _finding_filters("new", software, severity, source, q, _parse_score(min_score),
                                     _parse_score(max_score))
    with get_conn() as conn:
        n = conn.execute(f"UPDATE findings AS f SET status='acknowledged' WHERE {' AND '.join(where)}",
                         params).rowcount
    return redirect("/", f"Acknowledged {n} item{'s' if n != 1 else ''}.", software=software, severity=severity,
                    source=source, q=q, min_score=min_score, max_score=max_score)


@app.post("/scan")
def scan_now(source_id: str = Form(""), back: str = Form("/")):
    ids = [int(source_id)] if source_id.isdigit() else None
    started = scanner.start_background_scan("manual", ids)
    back = back if back.startswith("/") else "/"
    if started:
        return redirect(back.split("?")[0], "Scan started. New items will appear when it finishes.")
    return redirect(back.split("?")[0], "A scan is already running.", "warn")


@app.get("/api/status")
def api_status():
    with get_conn() as conn:
        last = conn.execute("SELECT * FROM runs ORDER BY id DESC LIMIT 1").fetchone()
    return JSONResponse({"scanning": scanner.scan_in_progress(), "last_run": dict(last) if last else None})


# --------------------------------------------------------------------------- digest (cached articles)

DIGEST_PERIODS = {"1": "Last 24 hours", "7": "Last 7 days", "30": "Last 30 days", "all": "Everything cached"}
DIGEST_PAGE = 100
# Unscored articles (most news) always sort after scored ones; ties fall back to newest first.
DIGEST_SORTS = {
    "newest": "sort_at DESC",
    "score": "a.cvss IS NULL, a.cvss DESC, sort_at DESC",
    "score_asc": "a.cvss IS NULL, a.cvss ASC, sort_at DESC",
}


@app.get("/digest", response_class=HTMLResponse)
def digest_page(request: Request, period: str = "7", source: str = "", match: str = "", q: str = "",
                page: int = 1, sort: str = "newest"):
    period = period if period in DIGEST_PERIODS else "7"
    sort = sort if sort in DIGEST_SORTS else "newest"
    page = max(page, 1)
    where, params = [], []
    if period != "all":
        where.append("COALESCE(a.published_at, a.fetched_at) >= ?")
        params.append((datetime.now(timezone.utc) - timedelta(days=int(period))).isoformat())
    if match == "yes":
        where.append("EXISTS (SELECT 1 FROM findings f WHERE f.article_id = a.id)")
    elif match == "no":
        where.append("NOT EXISTS (SELECT 1 FROM findings f WHERE f.article_id = a.id)")
    if q.strip():
        where.append("(a.title LIKE ? OR a.content LIKE ? OR a.cve_id LIKE ?)")
        params += [f"%{q.strip()}%"] * 3
    base_where, base_params = list(where), list(params)  # every filter but source, for per-source counts
    if source.isdigit():
        where.append("a.source_id = ?")
        params.append(int(source))
    clause = ("WHERE " + " AND ".join(where)) if where else ""

    with get_conn() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM articles a {clause}", params).fetchone()[0]
        rows = conn.execute(
            f"""SELECT a.id, a.source_id, a.url, a.title, a.summary, a.cve_id, a.cvss, a.severity, a.author,
                       a.published_at, a.fetched_at, src.name AS source_name,
                       COALESCE(a.published_at, a.fetched_at) AS sort_at,
                       (SELECT group_concat(DISTINCT s.id || ':' || s.name) FROM findings f
                        JOIN software s ON s.id = f.software_id WHERE f.article_id = a.id) AS matched
                FROM articles a JOIN sources src ON src.id = a.source_id
                {clause} ORDER BY {DIGEST_SORTS[sort]} LIMIT ? OFFSET ?""",
            params + [DIGEST_PAGE, (page - 1) * DIGEST_PAGE],
        ).fetchall()
        base_clause = ("WHERE " + " AND ".join(base_where)) if base_where else ""
        per_source = conn.execute(
            f"""SELECT src.id, src.name, COUNT(a.id) AS n FROM sources src
                LEFT JOIN articles a ON a.source_id = src.id {('AND ' + ' AND '.join(base_where)) if base_where else ''}
                GROUP BY src.id ORDER BY src.name COLLATE NOCASE""", base_params,
        ).fetchall()
        period_total = conn.execute(f"SELECT COUNT(*) FROM articles a {base_clause}", base_params).fetchone()[0]
        cache_total = conn.execute("SELECT COUNT(*) FROM articles").fetchone()[0]
        today = conn.execute("SELECT COUNT(*) FROM articles WHERE fetched_at >= ?",
                             ((datetime.now(timezone.utc) - timedelta(days=1)).isoformat(),)).fetchone()[0]

    groups: list[tuple[str, list]] = []
    for r in rows:
        item = dict(r)
        item["matched"] = [tuple(m.split(":", 1)) for m in (r["matched"] or "").split(",") if ":" in m]
        label = day_label(r["sort_at"]) if sort == "newest" else ""  # day headings only make sense by date
        if not groups or groups[-1][0] != label:
            groups.append((label, []))
        groups[-1][1].append(item)

    # "newest" is the default, so it is left out of links (qs() drops empty values)
    filters = {"period": period, "source": source, "match": match, "q": q, "sort": "" if sort == "newest" else sort}
    pages = max(1, -(-total // DIGEST_PAGE))
    return render(request, "digest.html", groups=groups, total=total, per_source=per_source, filters=filters,
                  periods=DIGEST_PERIODS, period_total=period_total, cache_total=cache_total, today=today,
                  page=page, pages=pages, page_size=DIGEST_PAGE, sort=sort)


@app.get("/digest/{aid}", response_class=HTMLResponse)
def digest_article(request: Request, aid: int):
    with get_conn() as conn:
        a = conn.execute(
            "SELECT a.*, src.name AS source_name, src.kind AS source_kind FROM articles a "
            "JOIN sources src ON src.id = a.source_id WHERE a.id=?", (aid,),
        ).fetchone()
        if not a:
            return redirect("/digest", "That article is no longer in the cache.", "error")
        findings = conn.execute(
            "SELECT f.id, f.status, f.matched_term, s.id AS software_id, s.name AS software_name FROM findings f "
            "JOIN software s ON s.id = f.software_id WHERE f.article_id=? ORDER BY s.name", (aid,),
        ).fetchall()
    try:
        extra = json.loads(a["extra"]) if a["extra"] else {}
    except ValueError:
        extra = {}
    return render(request, "digest_article.html", a=a, findings=findings, extra=extra)


# --------------------------------------------------------------------------- software


def _software_rows(conn):
    return conn.execute(
        """SELECT s.*,
                  (SELECT COUNT(*) FROM findings f WHERE f.software_id=s.id AND f.status='new') AS new_count,
                  (SELECT group_concat(o.name, ', ') FROM software_owners so JOIN owners o ON o.id=so.owner_id
                   WHERE so.software_id=s.id) AS owner_names
           FROM software s ORDER BY s.name COLLATE NOCASE"""
    ).fetchall()


@app.get("/software", response_class=HTMLResponse)
def software_page(request: Request):
    with get_conn() as conn:
        rows = _software_rows(conn)
        owners = conn.execute("SELECT * FROM owners WHERE active=1 ORDER BY name").fetchall()
    return render(request, "software.html", rows=rows, owners=owners)


@app.post("/software")
def software_create(name: str = Form(...), vendor: str = Form(""), keywords: str = Form(""),
                    owner_ids: list[int] = Form([])):
    name = name.strip()
    if not name:
        return redirect("/software", "Enter a name for the software.", "error")
    try:
        with get_conn() as conn:
            sid = conn.execute(
                "INSERT INTO software(name, vendor, keywords, created_at) VALUES (?,?,?,?)",
                (name, vendor.strip(), clean_keywords(keywords), now_iso()),
            ).lastrowid
            conn.executemany("INSERT OR IGNORE INTO software_owners VALUES (?,?)", [(sid, o) for o in owner_ids])
    except sqlite3.IntegrityError:
        return redirect("/software", f"{name} is already on the list.", "error")
    return redirect("/software", f"Added {name}. It will be included in the next scan.")


@app.get("/software/{sid}", response_class=HTMLResponse)
def software_edit(request: Request, sid: int):
    with get_conn() as conn:
        sw = conn.execute("SELECT * FROM software WHERE id=?", (sid,)).fetchone()
        if not sw:
            return redirect("/software", "That software no longer exists.", "error")
        owners = conn.execute("SELECT * FROM owners ORDER BY name").fetchall()
        assigned = {r[0] for r in conn.execute("SELECT owner_id FROM software_owners WHERE software_id=?", (sid,))}
        recent = conn.execute(
            """SELECT f.*, src.name AS source_name FROM findings f LEFT JOIN sources src ON src.id=f.source_id
               WHERE f.software_id=? ORDER BY COALESCE(f.published_at, f.found_at) DESC LIMIT 15""", (sid,)
        ).fetchall()
    return render(request, "software_edit.html", sw=sw, owners=owners, assigned=assigned, recent=recent)


@app.post("/software/{sid}")
def software_update(sid: int, name: str = Form(...), vendor: str = Form(""), keywords: str = Form(""),
                    notes: str = Form(""), active: str = Form(""), owner_ids: list[int] = Form([])):
    try:
        with get_conn() as conn:
            conn.execute(
                "UPDATE software SET name=?, vendor=?, keywords=?, notes=?, active=? WHERE id=?",
                (name.strip(), vendor.strip(), clean_keywords(keywords), notes.strip(), 1 if active else 0, sid),
            )
            conn.execute("DELETE FROM software_owners WHERE software_id=?", (sid,))
            conn.executemany("INSERT OR IGNORE INTO software_owners VALUES (?,?)", [(sid, o) for o in owner_ids])
    except sqlite3.IntegrityError:
        return redirect(f"/software/{sid}", f"Another entry is already called {name}.", "error")
    return redirect("/software", f"Saved {name.strip()}.")


@app.post("/software/{sid}/delete")
def software_delete(sid: int):
    with get_conn() as conn:
        row = conn.execute("SELECT name FROM software WHERE id=?", (sid,)).fetchone()
        conn.execute("DELETE FROM software WHERE id=?", (sid,))
    return redirect("/software", f"Removed {row['name']} and its findings." if row else None)


# --------------------------------------------------------------------------- owners


@app.get("/owners", response_class=HTMLResponse)
def owners_page(request: Request):
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT o.*, (SELECT group_concat(s.name, ', ') FROM software_owners so JOIN software s
                            ON s.id=so.software_id WHERE so.owner_id=o.id) AS software_names
               FROM owners o ORDER BY o.name COLLATE NOCASE"""
        ).fetchall()
    return render(request, "owners.html", rows=rows)


@app.post("/owners")
def owner_create(name: str = Form(...), email: str = Form(...)):
    name, email = name.strip(), email.strip()
    if not name or "@" not in email:
        return redirect("/owners", "Enter a name and a valid email address.", "error")
    try:
        with get_conn() as conn:
            conn.execute("INSERT INTO owners(name, email, created_at) VALUES (?,?,?)", (name, email, now_iso()))
    except sqlite3.IntegrityError:
        return redirect("/owners", f"{email} is already an owner.", "error")
    return redirect("/owners", f"Added {name}. Assign software to them below or from the Software page.")


@app.get("/owners/{oid}", response_class=HTMLResponse)
def owner_edit(request: Request, oid: int):
    with get_conn() as conn:
        owner = conn.execute("SELECT * FROM owners WHERE id=?", (oid,)).fetchone()
        if not owner:
            return redirect("/owners", "That owner no longer exists.", "error")
        software = conn.execute("SELECT * FROM software ORDER BY name COLLATE NOCASE").fetchall()
        assigned = {r[0] for r in conn.execute("SELECT software_id FROM software_owners WHERE owner_id=?", (oid,))}
    return render(request, "owner_edit.html", owner=owner, software=software, assigned=assigned)


@app.post("/owners/{oid}")
def owner_update(oid: int, name: str = Form(...), email: str = Form(...), active: str = Form(""),
                 software_ids: list[int] = Form([])):
    if "@" not in email:
        return redirect(f"/owners/{oid}", "Enter a valid email address.", "error")
    try:
        with get_conn() as conn:
            conn.execute("UPDATE owners SET name=?, email=?, active=? WHERE id=?",
                         (name.strip(), email.strip(), 1 if active else 0, oid))
            conn.execute("DELETE FROM software_owners WHERE owner_id=?", (oid,))
            conn.executemany("INSERT OR IGNORE INTO software_owners VALUES (?,?)", [(s, oid) for s in software_ids])
    except sqlite3.IntegrityError:
        return redirect(f"/owners/{oid}", f"{email} belongs to another owner.", "error")
    return redirect("/owners", f"Saved {name.strip()}.")


@app.post("/owners/{oid}/delete")
def owner_delete(oid: int):
    with get_conn() as conn:
        row = conn.execute("SELECT name FROM owners WHERE id=?", (oid,)).fetchone()
        conn.execute("DELETE FROM owners WHERE id=?", (oid,))
    return redirect("/owners", f"Removed {row['name']}." if row else None)


# --------------------------------------------------------------------------- sources


@app.get("/sources", response_class=HTMLResponse)
def sources_page(request: Request):
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT src.*, (SELECT COUNT(*) FROM findings f WHERE f.source_id=src.id) AS finding_count,
                      (SELECT COUNT(*) FROM articles a WHERE a.source_id=src.id) AS cached_count
               FROM sources src ORDER BY src.name COLLATE NOCASE"""
        ).fetchall()
    return render(request, "sources.html", rows=rows)


@app.post("/sources")
def source_create(name: str = Form(...), kind: str = Form("rss"), url: str = Form(...)):
    name, url = name.strip(), url.strip()
    if kind not in SCRAPERS or not name or not url.startswith(("http://", "https://")):
        return redirect("/sources", "Enter a name, a type and a URL starting with http:// or https://.", "error")
    try:
        with get_conn() as conn:
            conn.execute("INSERT INTO sources(name, kind, url, created_at) VALUES (?,?,?,?)",
                         (name, kind, url, now_iso()))
    except sqlite3.IntegrityError:
        return redirect("/sources", f"A source called {name} already exists.", "error")
    return redirect("/sources", f"Added {name}. Use Check now to test it.")


@app.get("/sources/{sid}", response_class=HTMLResponse)
def source_edit(request: Request, sid: int):
    with get_conn() as conn:
        src = conn.execute("SELECT * FROM sources WHERE id=?", (sid,)).fetchone()
        nvd_api_key = get_settings(conn).get("nvd_api_key", "")
    if not src:
        return redirect("/sources", "That source no longer exists.", "error")
    return render(request, "source_edit.html", src=src, nvd_api_key=nvd_api_key)


@app.post("/sources/{sid}")
def source_update(sid: int, name: str = Form(...), kind: str = Form(...), url: str = Form(...),
                  enabled: str = Form(""), nvd_api_key: str = Form(""), has_nvd_key: str = Form("")):
    if kind not in SCRAPERS or not url.strip().startswith(("http://", "https://")):
        return redirect(f"/sources/{sid}", "Choose a type and enter a URL starting with http:// or https://.", "error")
    try:
        with get_conn() as conn:
            # A new URL or type invalidates the cached ETag / Last-Modified.
            conn.execute("UPDATE sources SET etag=NULL, last_modified=NULL WHERE id=? AND (url<>? OR kind<>?)",
                         (sid, url.strip(), kind))
            conn.execute("UPDATE sources SET name=?, kind=?, url=?, enabled=? WHERE id=?",
                         (name.strip(), kind, url.strip(), 1 if enabled else 0, sid))
            if has_nvd_key:  # the key field is only shown for NVD sources
                set_setting(conn, "nvd_api_key", nvd_api_key.strip())
    except sqlite3.IntegrityError:
        return redirect(f"/sources/{sid}", f"A source called {name} already exists.", "error")
    return redirect("/sources", f"Saved {name.strip()}.")


@app.post("/sources/{sid}/toggle")
def source_toggle(sid: int):
    with get_conn() as conn:
        conn.execute("UPDATE sources SET enabled = 1 - enabled WHERE id=?", (sid,))
    return redirect("/sources")


@app.post("/sources/{sid}/delete")
def source_delete(sid: int):
    with get_conn() as conn:
        row = conn.execute("SELECT name FROM sources WHERE id=?", (sid,)).fetchone()
        conn.execute("DELETE FROM sources WHERE id=?", (sid,))
    return redirect("/sources", f"Removed {row['name']} and its cached articles. Its findings are kept." if row else None)


# --------------------------------------------------------------------------- settings & log


SETTING_FIELDS = ["scan_interval_minutes", "lookback_days", "cache_retention_days", "nvd_api_key", "smtp_host", "smtp_port",
                  "smtp_username", "smtp_from", "proxy_url", "proxy_username", "proxy_no_proxy", "proxy_ca_bundle"]
PROXY_MODES = ("system", "manual", "none")
DEFAULT_TEST_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1"


@app.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request):
    with get_conn() as conn:
        s = get_settings(conn)
    return render(request, "settings.html", s=s, smtp_ok=smtp_configured(s), system_certs=SYSTEM_CERTS)


@app.post("/settings")
async def settings_save(request: Request):
    form = await request.form()
    with get_conn() as conn:
        for key in SETTING_FIELDS:
            val = str(form.get(key, "")).strip()
            if key in ("scan_interval_minutes", "lookback_days", "cache_retention_days", "smtp_port")                     and not val.isdigit():
                continue
            set_setting(conn, key, val)
        if form.get("smtp_password"):
            set_setting(conn, "smtp_password", str(form["smtp_password"]))
        if form.get("clear_password"):
            set_setting(conn, "smtp_password", "")
        set_setting(conn, "smtp_starttls", "1" if form.get("smtp_starttls") else "0")
        set_setting(conn, "notify_enabled", "1" if form.get("notify_enabled") else "0")
        set_setting(conn, "nvd_vendor_search", "1" if form.get("nvd_vendor_search") else "0")
        mode = str(form.get("proxy_mode", "system"))
        set_setting(conn, "proxy_mode", mode if mode in PROXY_MODES else "system")
        if form.get("proxy_password"):
            set_setting(conn, "proxy_password", str(form["proxy_password"]))
        if form.get("clear_proxy_password"):
            set_setting(conn, "proxy_password", "")
        s = get_settings(conn)
    if s["proxy_mode"] == "manual" and not s.get("proxy_url"):
        return redirect("/settings", "Settings saved, but no proxy address is set, so scans will connect directly.", "error")
    ca = s.get("proxy_ca_bundle", "")
    if ca and not os.path.isfile(ca):
        return redirect("/settings", f"Settings saved, but the CA certificate file {ca} was not found.", "error")
    return redirect("/settings", "Settings saved.")


@app.post("/settings/test-connection")
def settings_test_connection(url: str = Form(DEFAULT_TEST_URL)):
    url = url.strip() or DEFAULT_TEST_URL
    if not url.lower().startswith(("http://", "https://")):
        return redirect("/settings", "Enter a URL starting with http:// or https://.", "error")
    with get_conn() as conn:
        s = get_settings(conn)
    try:
        result = scrapers.test_connection(s, url)
    except Exception as exc:  # noqa: BLE001
        message = str(exc)
        if s.get("proxy_password"):  # never echo the proxy password, plain or URL-encoded
            for secret in {s["proxy_password"], quote(s["proxy_password"], safe="")}:
                message = message.replace(secret, "****")
        if "CERTIFICATE_VERIFY_FAILED" in message:
            message = ("the proxy is inspecting HTTPS traffic and its certificate isn't trusted. "
                       + ("Ask IT to install your organisation's root certificate in the Windows certificate store, or "
                          if SYSTEM_CERTS else "Run pip install -r requirements.txt and restart ThreatMonitor, or ")
                       + "set CA certificate file below. Details: " + message)
        return redirect("/settings", f"Connection test failed: {message[:400]}", "error")
    return redirect("/settings", f"Connection test: {result}")


@app.post("/settings/test-email")
def settings_test_email(to: str = Form(...)):
    with get_conn() as conn:
        s = get_settings(conn)
    if not smtp_configured(s):
        return redirect("/settings", "Add an SMTP server and From address first.", "error")
    try:
        send_email(s, to.strip(), "[ThreatMonitor] Test email",
                   "This is a test from ThreatMonitor. Owner notifications will arrive like this.")
    except Exception as exc:  # noqa: BLE001
        return redirect("/settings", f"Test email failed: {exc}", "error")
    return redirect("/settings", f"Test email sent to {to.strip()}.")


@app.get("/diagnostics", response_class=HTMLResponse)
def diagnostics_page(request: Request):
    return _render_diagnostics(request)


def _render_diagnostics(request: Request, probe: dict | None = None, probe_error: str | None = None,
                        probe_url: str = "") -> HTMLResponse:
    with get_conn() as conn:
        s = get_settings(conn)
        sources = conn.execute("SELECT * FROM sources ORDER BY name COLLATE NOCASE").fetchall()
        requests_log = conn.execute("SELECT * FROM network_log ORDER BY id DESC LIMIT 100").fetchall()
    env = diagnostics.environment()
    net = diagnostics.network(s, sources)
    failing = [src for src in sources if src["enabled"] and src["last_status"] == "error"]
    if not probe_url:
        probe_url = next((src["url"] for src in failing if src["url"].startswith("https://")), "") \
            or "https://www.bleepingcomputer.com/feed/"
    return render(request, "diagnostics.html", env=env, net=net, failing=failing, requests_log=requests_log,
                  probe=probe, probe_error=probe_error, probe_url=probe_url,
                  report=diagnostics.report(env, net, failing, requests_log))


@app.post("/diagnostics/certificate", response_class=HTMLResponse)
def diagnostics_certificate(request: Request, url: str = Form(...)):
    url = url.strip()
    with get_conn() as conn:
        s = get_settings(conn)
    probe, error = None, None
    try:
        probe = diagnostics.certificate_probe(s, url)
    except Exception as exc:  # noqa: BLE001
        error = f"{type(exc).__name__}: {exc}"
        if s.get("proxy_password"):
            for secret in {s["proxy_password"], quote(s["proxy_password"], safe="")}:
                error = error.replace(secret, "****")
    return _render_diagnostics(request, probe=probe, probe_error=error, probe_url=url)


@app.post("/diagnostics/clear-log")
def diagnostics_clear_log():
    with get_conn() as conn:
        conn.execute("DELETE FROM network_log")
    return redirect("/diagnostics", "Request log cleared.")


@app.get("/log", response_class=HTMLResponse)
def log_page(request: Request):
    with get_conn() as conn:
        notes = conn.execute("SELECT * FROM notifications ORDER BY id DESC LIMIT 100").fetchall()
        runs = conn.execute("SELECT * FROM runs ORDER BY id DESC LIMIT 20").fetchall()
        smtp_ok = smtp_configured(get_settings(conn))
    return render(request, "log.html", notes=notes, runs=runs, smtp_ok=smtp_ok)
