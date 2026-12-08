"""Source scrapers. Each scraper returns a list of finding dicts for the given targets."""
from __future__ import annotations

import calendar
import logging
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Callable

import feedparser
import requests

from .matching import Target, clean_text, first_cve, is_security_related, severity_from_cvss, term_pattern

log = logging.getLogger(__name__)

USER_AGENT = "ThreatMonitor/1.0 (security advisory watcher)"
TIMEOUT = 30

session = requests.Session()
session.headers.update({"User-Agent": USER_AGENT, "Accept": "*/*"})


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


def finding(target: Target, *, title: str, url: str, summary: str = "", matched: str | None = None,
            published: datetime | None = None, cve_id: str | None = None, cvss: float | None = None,
            severity: str | None = None) -> dict:
    return {
        "software_id": target.id,
        "title": title.strip()[:500],
        "url": url.strip(),
        "summary": summary,
        "matched_term": matched,
        "published_at": _iso(published),
        "cve_id": cve_id,
        "cvss": cvss,
        "severity": severity or severity_from_cvss(cvss),
    }


# --------------------------------------------------------------------------- RSS / Atom


def scrape_rss(source, targets: list[Target], since: datetime, settings: dict) -> list[dict]:
    resp = session.get(source["url"], timeout=TIMEOUT)
    resp.raise_for_status()
    feed = feedparser.parse(resp.content)
    if feed.bozo and not feed.entries:
        raise ValueError(f"Could not parse feed: {feed.bozo_exception}")

    results = []
    for entry in feed.entries:
        struct = entry.get("published_parsed") or entry.get("updated_parsed")
        published = datetime.fromtimestamp(calendar.timegm(struct), tz=timezone.utc) if struct else None
        if published and published < since:
            continue
        title = clean_text(entry.get("title"), None)
        body = entry.get("summary") or ""
        if entry.get("content"):
            body = " ".join(c.get("value", "") for c in entry.content) or body
        full_text = f"{title} {clean_text(body, None)}"
        link = entry.get("link") or entry.get("id")
        if not link or not title:
            continue
        for target in targets:
            term = target.match(full_text)
            if term:
                results.append(finding(
                    target, title=title, url=link, summary=clean_text(entry.get("summary") or body),
                    matched=term, published=published, cve_id=first_cve(full_text),
                ))
    return results


# --------------------------------------------------------------------------- NVD (official CVE list)


def _nvd_metrics(cve: dict) -> tuple[float | None, str | None]:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        primary = next((m for m in entries if m.get("type") == "Primary"), entries[0])
        data = primary.get("cvssData", {})
        score = data.get("baseScore")
        sev = (data.get("baseSeverity") or primary.get("baseSeverity") or "").lower() or None
        return score, sev
    return None, None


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


def scrape_nvd(source, targets: list[Target], since: datetime, settings: dict) -> list[dict]:
    api_key = (settings.get("nvd_api_key") or "").strip()
    headers = {"apiKey": api_key} if api_key else {}
    # NVD rate limits: 5 requests / 30s without a key, 50 / 30s with one.
    delay = 0.7 if api_key else 6.5
    end = datetime.now(timezone.utc)
    start = max(since, end - timedelta(days=119))  # API caps ranges at 120 days
    fmt = "%Y-%m-%dT%H:%M:%S.000"

    results, seen = [], set()
    first = True
    for target in targets:
        for term in target.terms:
            if not first:
                time.sleep(delay)
            first = False
            params = {
                "keywordSearch": term,
                "pubStartDate": start.strftime(fmt),
                "pubEndDate": end.strftime(fmt),
                "resultsPerPage": 200,
            }
            resp = session.get(source["url"], params=params, headers=headers, timeout=TIMEOUT)
            if resp.status_code == 403:
                raise RuntimeError("NVD rate limit hit (HTTP 403). Add an NVD API key in Settings.")
            resp.raise_for_status()
            for item in resp.json().get("vulnerabilities", []):
                cve = item.get("cve", {})
                cve_id = cve.get("id")
                if not cve_id or (target.id, cve_id) in seen:
                    continue
                if cve.get("vulnStatus") == "Rejected":
                    continue
                desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
                if not _vendor_matches(target, cve, desc):
                    continue
                matched = target.match(desc) or term
                score, sev = _nvd_metrics(cve)
                seen.add((target.id, cve_id))
                results.append(finding(
                    target, title=f"{cve_id}: {clean_text(desc, 160)}",
                    url=f"https://nvd.nist.gov/vuln/detail/{cve_id}", summary=clean_text(desc),
                    matched=matched, published=_parse_dt(cve.get("published")), cve_id=cve_id,
                    cvss=score, severity=sev,
                ))
    return results


# --------------------------------------------------------------------------- CISA KEV


def scrape_cisa_kev(source, targets: list[Target], since: datetime, settings: dict) -> list[dict]:
    resp = session.get(source["url"], timeout=TIMEOUT)
    resp.raise_for_status()
    data = resp.json()
    results = []
    for vuln in data.get("vulnerabilities", []):
        added = _parse_dt(vuln.get("dateAdded"))
        if added and added < since:
            continue
        haystack = " ".join(str(vuln.get(k, "")) for k in ("vendorProject", "product", "vulnerabilityName"))
        cve_id = vuln.get("cveID", "")
        for target in targets:
            term = target.match(haystack)
            if not term:
                continue
            summary = clean_text(vuln.get("shortDescription", ""))
            action = vuln.get("requiredAction")
            if action:
                summary = f"{summary} Required action: {action} (due {vuln.get('dueDate', 'n/a')})."
            if (vuln.get("knownRansomwareCampaignUse") or "").lower() == "known":
                summary += " Known to be used in ransomware campaigns."
            results.append(finding(
                target, title=f"Actively exploited: {cve_id} {vuln.get('vulnerabilityName', '')}",
                url=f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={cve_id}",
                summary=summary, matched=term, published=added, cve_id=cve_id, severity="critical",
            ))
    return results


# --------------------------------------------------------------------------- Hacker News (Algolia search)


def scrape_hn_search(source, targets: list[Target], since: datetime, settings: dict) -> list[dict]:
    results, seen = [], set()
    for target in targets:
        for term in target.terms:
            params = {
                "query": term,
                "tags": "story",
                "numericFilters": f"created_at_i>{int(since.timestamp())}",
                "hitsPerPage": 50,
            }
            resp = session.get(source["url"], params=params, timeout=TIMEOUT)
            resp.raise_for_status()
            for hit in resp.json().get("hits", []):
                title = hit.get("title") or ""
                # HN is general interest: require the term in the title and a security signal.
                if not target.match(title) or not is_security_related(title):
                    continue
                item_url = f"https://news.ycombinator.com/item?id={hit.get('objectID')}"
                if (target.id, item_url) in seen:
                    continue
                seen.add((target.id, item_url))
                ext = hit.get("url")
                summary = f"{hit.get('points', 0)} points, {hit.get('num_comments', 0)} comments."
                if ext:
                    summary += f" Links to {ext}"
                results.append(finding(
                    target, title=title, url=item_url, summary=summary, matched=term,
                    published=_parse_dt(hit.get("created_at")), cve_id=first_cve(title),
                ))
            time.sleep(0.3)
    return results


SCRAPERS: dict[str, tuple[str, Callable]] = {
    "rss": ("RSS / Atom feed", scrape_rss),
    "nvd": ("NVD CVE API", scrape_nvd),
    "cisa_kev": ("CISA KEV catalog", scrape_cisa_kev),
    "hn_search": ("Hacker News search", scrape_hn_search),
}
