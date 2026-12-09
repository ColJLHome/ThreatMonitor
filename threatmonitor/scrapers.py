"""Source scrapers.

Each scraper downloads what a source offers and returns a FetchResult of *articles*, all of which
are cached in the database. Feed-style sources (RSS, CISA KEV) set ``rematch`` so the scanner
matches the cached articles against the watch list; search-style sources (NVD, Hacker News) query
per search term and attach their own ``matches`` to each article.
"""
from __future__ import annotations

import calendar
import json
import logging
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable
from urllib.parse import quote, urlsplit, urlunsplit

import feedparser
import requests

from .matching import Target, clean_text, first_cve, is_security_related, severity_from_cvss, term_pattern

log = logging.getLogger(__name__)

USER_AGENT = "ThreatMonitor/1.0 (security advisory watcher)"
TIMEOUT = 30
MAX_CONTENT = 20000



class ProxySession(requests.Session):
    """A session whose proxy comes from Settings rather than only from the environment.

    proxy_mode is "system" (HTTP_PROXY / HTTPS_PROXY / NO_PROXY variables, or the Windows proxy
    settings), "manual" (proxy_url, with hosts in no_proxy going direct) or "none" (always direct).
    """

    proxy_mode = "system"
    proxy_url: str | None = None
    proxy_password = ""
    no_proxy: list[str] = []

    def request(self, method, url, **kwargs):
        if self.proxy_mode == "manual" and self.proxy_url and "proxies" not in kwargs:
            if not _bypass(url, self.no_proxy):
                kwargs["proxies"] = {"http": self.proxy_url, "https": self.proxy_url}
        started = time.monotonic()
        try:
            resp = super().request(method, url, **kwargs)
        except Exception as exc:
            _log_request(method, url, kwargs, None, f"{type(exc).__name__}: {exc}", started)
            raise
        _log_request(method, url, kwargs, resp.status_code, None, started)
        return resp

    def route(self, url: str) -> str:
        """Plain description of how a request to url will travel, with any credentials hidden."""
        if self.proxy_mode == "none":
            return "direct (proxy turned off)"
        if self.proxy_mode == "manual":
            if not self.proxy_url:
                return "direct (no proxy address set)"
            if _bypass(url, self.no_proxy):
                return "direct (in the bypass list)"
            return f"proxy {_hide_credentials(self.proxy_url)}"
        try:
            proxies = requests.utils.get_environ_proxies(url)
        except Exception:  # noqa: BLE001
            proxies = {}
        scheme = urlsplit(url).scheme
        proxy = proxies.get(scheme) or proxies.get("all")
        return f"system proxy {_hide_credentials(proxy)}" if proxy else "direct (no system proxy)"


def _hide_credentials(text: str) -> str:
    return re.sub(r"://[^/@\s]+@", "://****@", text or "")


NETWORK_LOG_KEEP = 500


def _log_request(method: str, url: str, kwargs: dict, status: int | None, error: str | None, started: float) -> None:
    """Record the request for the Diagnostics page. Logging must never break a download."""
    try:
        from .db import get_conn, now_iso

        if kwargs.get("params"):
            url = requests.Request(method, url, params=kwargs["params"]).prepare().url
        route = session.route(url)
        if error:
            error = _hide_credentials(error)
            if session.proxy_password:
                for secret in {session.proxy_password, quote(session.proxy_password, safe="")}:
                    error = error.replace(secret, "****")
        with get_conn() as conn:
            row = conn.execute(
                "INSERT INTO network_log(at, method, url, route, status, error, duration_ms) VALUES (?,?,?,?,?,?,?)",
                (now_iso(), method.upper(), url[:1000], route, status, (error or None) and error[:2000],
                 int((time.monotonic() - started) * 1000)),
            ).lastrowid
            if row % 50 == 0:
                conn.execute("DELETE FROM network_log WHERE id <= ?", (row - NETWORK_LOG_KEEP,))
    except Exception:  # noqa: BLE001
        log.debug("Could not record request to %s", url, exc_info=True)


def _bypass(url: str, no_proxy: list[str]) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    for entry in no_proxy:
        entry = entry.lstrip("*").lstrip(".")
        if entry == "" or host == entry or host.endswith("." + entry):
            return True
    return False


def proxy_url_from_settings(settings: dict) -> str | None:
    """The manual proxy URL with credentials added, or None if none is set."""
    raw = (settings.get("proxy_url") or "").strip()
    if not raw:
        return None
    if "://" not in raw:
        raw = "http://" + raw
    parts = urlsplit(raw)
    user = (settings.get("proxy_username") or "").strip()
    if user and parts.hostname and "@" not in parts.netloc:
        auth = quote(user, safe="")
        if settings.get("proxy_password"):
            auth += ":" + quote(settings["proxy_password"], safe="")
        parts = parts._replace(netloc=f"{auth}@{parts.netloc}")
    return urlunsplit(parts)


def configure_network(settings: dict) -> None:
    """Apply the proxy and certificate settings to the shared session. Called before each scan."""
    mode = settings.get("proxy_mode") or "system"
    session.proxy_mode = mode
    session.proxy_url = proxy_url_from_settings(settings) if mode == "manual" else None
    session.proxy_password = settings.get("proxy_password") or ""
    session.no_proxy = [h.strip().lower() for h in re.split(r"[,\s;]+", settings.get("proxy_no_proxy") or "")
                        if h.strip()]
    # "system" reads proxy environment variables and the Windows proxy settings; the other modes must not.
    session.trust_env = mode == "system"
    session.proxies = {}
    ca = (settings.get("proxy_ca_bundle") or "").strip()
    session.verify = ca or True


def test_connection(settings: dict, url: str) -> str:
    """Fetch url with the current network settings and describe the result. Raises on failure."""
    configure_network(settings)
    started = time.monotonic()
    with session.get(url, timeout=TIMEOUT, stream=True) as resp:
        took = time.monotonic() - started
        return f"HTTP {resp.status_code} {resp.reason} from {urlsplit(url).hostname} in {took:.1f}s, {session.route(url)}."


session = ProxySession()
session.headers.update({"User-Agent": USER_AGENT, "Accept": "*/*"})


@dataclass
class FetchResult:
    articles: list[dict] = field(default_factory=list)
    rematch: bool = False          # scanner should match cached articles against targets
    not_modified: bool = False     # server answered 304; nothing new downloaded
    etag: str | None = None
    last_modified: str | None = None


def _iso(dt: datetime | None) -> str | None:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat() if dt else None


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        try:
            dt = datetime.strptime(value[:10], "%Y-%m-%d")
        except ValueError:
            return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def article(*, url: str, title: str, summary: str = "", content: str = "", author: str | None = None,
            published: datetime | None = None, cve_id: str | None = None, cvss: float | None = None,
            severity: str | None = None, extra: dict | None = None) -> dict:
    return {
        "url": url.strip(),
        "title": title.strip()[:500],
        "summary": summary,
        "content": content[:MAX_CONTENT],
        "author": author,
        "published_at": _iso(published),
        "cve_id": cve_id,
        "cvss": cvss,
        "severity": severity or severity_from_cvss(cvss),
        "extra": json.dumps(extra) if extra else None,
        "matches": [],  # list of (target_id, term) for search-style sources
    }


def _conditional_get(source, url: str | None = None) -> requests.Response:
    headers = {}
    if source["etag"]:
        headers["If-None-Match"] = source["etag"]
    if source["last_modified"]:
        headers["If-Modified-Since"] = source["last_modified"]
    resp = session.get(url or source["url"], headers=headers, timeout=TIMEOUT)
    if resp.status_code != 304:
        resp.raise_for_status()
    return resp


# --------------------------------------------------------------------------- RSS / Atom


def scrape_rss(source, targets: list[Target], since: datetime, settings: dict) -> FetchResult:
    resp = _conditional_get(source)
    if resp.status_code == 304:
        return FetchResult(rematch=True, not_modified=True, etag=source["etag"], last_modified=source["last_modified"])
    feed = feedparser.parse(resp.content)
    if feed.bozo and not feed.entries:
        raise ValueError(f"Could not parse feed: {feed.bozo_exception}")

    articles = []
    for entry in feed.entries:
        struct = entry.get("published_parsed") or entry.get("updated_parsed")
        published = datetime.fromtimestamp(calendar.timegm(struct), tz=timezone.utc) if struct else None
        title = clean_text(entry.get("title"), None)
        link = entry.get("link") or entry.get("id")
        if not link or not title:
            continue
        body = entry.get("summary") or ""
        if entry.get("content"):
            body = " ".join(c.get("value", "") for c in entry.content) or body
        content = clean_text(body, None, paragraphs=True)
        tags = [t.get("term") for t in entry.get("tags", []) if t.get("term")]
        articles.append(article(
            url=link, title=title, summary=clean_text(entry.get("summary") or body), content=content,
            author=entry.get("author"), published=published, cve_id=first_cve(f"{title} {content}"),
            extra={"Tags": ", ".join(tags)} if tags else None,
        ))
    return FetchResult(articles, rematch=True, etag=resp.headers.get("ETag"),
                       last_modified=resp.headers.get("Last-Modified"))


# --------------------------------------------------------------------------- NVD (official CVE list)


def _nvd_metrics(cve: dict) -> tuple[float | None, str | None, str | None]:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        primary = next((m for m in entries if m.get("type") == "Primary"), entries[0])
        data = primary.get("cvssData", {})
        sev = (data.get("baseSeverity") or primary.get("baseSeverity") or "").lower() or None
        return data.get("baseScore"), sev, data.get("vectorString")
    return None, None, None


def _vendor_matches(target: Target, cve: dict, desc: str) -> bool:
    """With a vendor set, keep only CVEs tied to that vendor (cuts 'runs on Windows' noise)."""
    vendor = target.vendor.strip()
    if not vendor:
        return True
    if term_pattern(vendor).search(desc):
        return True
    squashed = re.sub(r"[^a-z0-9]", "", vendor.lower())
    source_id = re.sub(r"[^a-z0-9@.]", "", (cve.get("sourceIdentifier") or "").lower())
    if squashed and squashed in source_id.split("@")[-1].replace(".", ""):
        return True
    cpe_vendor = re.sub(r"\s+", "_", vendor.lower())
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for m in node.get("cpeMatch", []):
                parts = m.get("criteria", "").split(":")
                if len(parts) > 3 and parts[3] in (cpe_vendor, squashed):
                    return True
    return False


def scrape_nvd(source, targets: list[Target], since: datetime, settings: dict) -> FetchResult:
    api_key = (settings.get("nvd_api_key") or "").strip()
    headers = {"apiKey": api_key} if api_key else {}
    # NVD rate limits: 5 requests / 30s without a key, 50 / 30s with one.
    delay = 0.7 if api_key else 6.5
    end = datetime.now(timezone.utc)
    start = max(since, end - timedelta(days=119))  # API caps ranges at 120 days
    fmt = "%Y-%m-%dT%H:%M:%S.000"

    # One NVD search per distinct term. Product names are searched as typed; with vendor search on,
    # the vendor name is searched too, because CVE descriptions often name the vendor's product line
    # ("TeamViewer Remote") rather than the exact product being watched ("TeamViewer Host").
    vendor_search = settings.get("nvd_vendor_search", "1") == "1"
    queries: dict[str, tuple[str, list[Target]]] = {}
    for target in targets:
        terms = list(target.terms)
        vendor = target.vendor.strip()
        if vendor_search and vendor and vendor.lower() not in {t.lower() for t in terms}:
            terms.append(vendor)
        for term in terms:
            queries.setdefault(term.lower(), (term, []))[1].append(target)

    by_url: dict[str, dict] = {}
    first = True
    for term, term_targets in queries.values():
        start_index, total = 0, None
        while total is None or start_index < total:
            if not first:
                time.sleep(delay)
            first = False
            params = {"keywordSearch": term, "pubStartDate": start.strftime(fmt),
                      "pubEndDate": end.strftime(fmt), "resultsPerPage": NVD_PAGE_SIZE, "startIndex": start_index}
            resp = _nvd_get(source["url"], params, headers, delay)
            if resp.status_code == 403:
                raise RuntimeError("NVD rate limit hit (HTTP 403). Add an NVD API key in Settings.")
            resp.raise_for_status()
            data = resp.json()
            items = data.get("vulnerabilities", [])
            total = min(int(data.get("totalResults") or 0), NVD_MAX_RESULTS)
            start_index += len(items)
            if not items:
                break
            for item in items:
                _add_nvd_item(item, term, term_targets, by_url)
    return FetchResult(list(by_url.values()))


NVD_PAGE_SIZE = 500     # results per request; NVD allows up to 2000
NVD_MAX_RESULTS = 2000  # safety cap per search term
NVD_ATTEMPTS = 3        # NVD often times out or returns 5xx briefly; retry before failing the source
NVD_TIMEOUT = 60


def _nvd_get(url: str, params: dict, headers: dict, delay: float) -> requests.Response:
    for attempt in range(1, NVD_ATTEMPTS + 1):
        try:
            resp = session.get(url, params=params, headers=headers, timeout=NVD_TIMEOUT)
            if resp.status_code < 500 or attempt == NVD_ATTEMPTS:
                return resp
            log.warning("NVD returned HTTP %s for %r, retrying", resp.status_code, params.get("keywordSearch"))
        except (requests.Timeout, requests.ConnectionError) as exc:
            if attempt == NVD_ATTEMPTS:
                raise
            log.warning("NVD request for %r failed (%s), retrying", params.get("keywordSearch"), exc)
        time.sleep(delay * attempt * 2)
    raise AssertionError("unreachable")


def _add_nvd_item(item: dict, term: str, term_targets: list[Target], by_url: dict[str, dict]) -> None:
    cve = item.get("cve", {})
    cve_id = cve.get("id")
    if not cve_id or cve.get("vulnStatus") == "Rejected":
        return
    url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    if url not in by_url:
        score, sev, vector = _nvd_metrics(cve)
        cwes = sorted({d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])
                       if d.get("value", "").startswith("CWE-")})
        refs = [r["url"] for r in cve.get("references", [])[:8] if r.get("url")]
        extra = {"Status": cve.get("vulnStatus"), "Reported by": cve.get("sourceIdentifier"),
                 "CVSS vector": vector, "Weaknesses": ", ".join(cwes) or None,
                 "References": refs or None}
        by_url[url] = article(
            url=url, title=f"{cve_id}: {clean_text(desc, 160)}", summary=clean_text(desc),
            content=clean_text(desc, None), published=_parse_dt(cve.get("published")),
            cve_id=cve_id, cvss=score, severity=sev,
            extra={k: v for k, v in extra.items() if v},
        )
    art = by_url[url]
    for target in term_targets:
        if target.id in {t for t, _ in art["matches"]} or not _vendor_matches(target, cve, desc):
            continue
        art["matches"].append((target.id, target.match(desc) or term))


# --------------------------------------------------------------------------- CISA KEV


def scrape_cisa_kev(source, targets: list[Target], since: datetime, settings: dict) -> FetchResult:
    resp = _conditional_get(source)
    if resp.status_code == 304:
        return FetchResult(rematch=True, not_modified=True, etag=source["etag"], last_modified=source["last_modified"])
    articles = []
    # The catalog holds every KEV ever added; cache only entries inside the look-back window.
    for vuln in resp.json().get("vulnerabilities", []):
        added = _parse_dt(vuln.get("dateAdded"))
        if added and added < since:
            continue
        cve_id = vuln.get("cveID", "")
        vendor, product = vuln.get("vendorProject", ""), vuln.get("product", "")
        summary = clean_text(vuln.get("shortDescription", ""))
        ransomware = (vuln.get("knownRansomwareCampaignUse") or "").lower() == "known"
        extra = {"Vendor": vendor, "Product": product, "Required action": vuln.get("requiredAction"),
                 "Due date": vuln.get("dueDate"), "Ransomware use": "Known" if ransomware else None,
                 "Notes": vuln.get("notes")}
        articles.append(article(
            url=f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={cve_id}",
            title=f"Actively exploited: {cve_id} {vuln.get('vulnerabilityName', '')}",
            summary=summary, content=f"{vendor} {product}. {summary}",
            published=added, cve_id=cve_id, severity="critical",
            extra={k: v for k, v in extra.items() if v},
        ))
    return FetchResult(articles, rematch=True, etag=resp.headers.get("ETag"),
                       last_modified=resp.headers.get("Last-Modified"))


# --------------------------------------------------------------------------- Hacker News (Algolia search)


def scrape_hn_search(source, targets: list[Target], since: datetime, settings: dict) -> FetchResult:
    by_url: dict[str, dict] = {}
    for target in targets:
        for term in target.terms:
            params = {"query": term, "tags": "story", "hitsPerPage": 50,
                      "numericFilters": f"created_at_i>{int(since.timestamp())}"}
            resp = session.get(source["url"], params=params, timeout=TIMEOUT)
            resp.raise_for_status()
            for hit in resp.json().get("hits", []):
                title = hit.get("title") or ""
                # HN is general interest: only security stories are worth caching.
                if not is_security_related(title):
                    continue
                url = f"https://news.ycombinator.com/item?id={hit.get('objectID')}"
                if url not in by_url:
                    ext = hit.get("url")
                    summary = f"{hit.get('points', 0)} points, {hit.get('num_comments', 0)} comments."
                    if ext:
                        summary += f" Links to {ext}"
                    by_url[url] = article(
                        url=url, title=title, summary=summary, content=clean_text(hit.get("story_text"), None, paragraphs=True),
                        author=hit.get("author"), published=_parse_dt(hit.get("created_at")),
                        cve_id=first_cve(title),
                        extra={k: v for k, v in {"Story link": ext, "Points": hit.get("points"),
                                                 "Comments": hit.get("num_comments")}.items() if v},
                    )
                if target.match(title) and target.id not in {t for t, _ in by_url[url]["matches"]}:
                    by_url[url]["matches"].append((target.id, target.match(title)))
            time.sleep(0.3)
    return FetchResult(list(by_url.values()))


SCRAPERS: dict[str, tuple[str, Callable[..., FetchResult]]] = {
    "rss": ("RSS / Atom feed", scrape_rss),
    "nvd": ("NVD CVE API", scrape_nvd),
    "cisa_kev": ("CISA KEV catalog", scrape_cisa_kev),
    "hn_search": ("Hacker News search", scrape_hn_search),
}
