# ThreatMonitor

ThreatMonitor watches security news sites and CVE feeds for mentions of the software you run. Each scan checks the sources, stores matches in SQLite, and emails each owner one digest covering the software they own.

## Run it

```powershell
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python -m threatmonitor serve        # http://127.0.0.1:8000
```

The server also runs the scheduled scans; set how often in **Settings**. To run a single scan from the command line (for example from Task Scheduler or cron):

```powershell
.venv\Scripts\python -m threatmonitor scan
```

| Environment variable | Purpose |
| --- | --- |
| `THREATMONITOR_DB` | Path to the SQLite file. Default: `threatmonitor.db` in the project root |
| `THREATMONITOR_NO_SCHEDULER=1` | Serve the UI without background scans |

The UI has no login. It listens on `127.0.0.1` by default. Put it behind a reverse proxy with authentication before you expose it on a network.

## Pages

- **Findings**: new items grouped by day, with a 30-day chart of activity by severity. Acknowledge, dismiss or filter items here.
- **Software**: the watch list. Matching uses the name plus any extra search terms, as whole words, ignoring case. When a **vendor** is set, a CVE is kept only if it names that vendor, comes from that vendor's CNA, or lists the vendor in its CPE data. This stops results like "Windows" pulling in every third-party product that runs on Windows.
- **Owners**: people to notify, and which software each one owns.
- **Sources**: add, edit, turn off or check each source on its own.
- **Emails sent**: every digest. Until SMTP is set up, digests are recorded here instead of being sent.
- **Settings**: scan interval, how many days back to look, NVD API key, SMTP.

## Source types

| Type | What it does | Built-in sources |
| --- | --- | --- |
| RSS / Atom feed | Matches every recent article against the watch list | The Hacker News, BleepingComputer, Krebs on Security |
| NVD CVE API | Runs a keyword search per search term. Records the CVSS score and severity | NVD (the official CVE list) |
| CISA KEV catalog | Matches actively exploited CVEs by vendor and product. Marked critical | CISA Known Exploited Vulnerabilities |
| Hacker News search | Searches news.ycombinator.com stories by term. Keeps only titles with a security signal | Hacker News (Y Combinator) |

Any other site that publishes an RSS or Atom feed can be added as a source from the UI.

**NVD rate limits:** without an API key, NVD allows 5 requests every 30 seconds, so each search term adds about 6 seconds to a scan. A free key from <https://nvd.nist.gov/developers/request-an-api-key> cuts that to under a second.

## Layout

```
threatmonitor/
  db.py         schema, default sources and settings
  matching.py   term matching, text cleanup, CVSS to severity
  scrapers.py   one function per source type (SCRAPERS registry)
  scanner.py    runs the scrapers, stores findings, scheduler thread
  notifier.py   per-owner email digests
  app.py        FastAPI routes
  templates/    Jinja pages
  static/       style.css, app.js (optional enhancements only)
```

To add a source type, write `scrape_<kind>(source, targets, since, settings)` in `scrapers.py` that returns finding dicts, then register it in `SCRAPERS`. It then appears in the Type menu in the UI.
