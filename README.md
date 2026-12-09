# ThreatMonitor

ThreatMonitor watches security news sites and CVE feeds for mentions of the software you run. Each scan downloads every source into a local SQLite cache, matches the cache against your watch list, and emails each owner one digest covering the software they own.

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

- **Digest**: everything downloaded from every source, matched or not. Filter by source, period or whether it mentions your software, search the full cached text, and open the cached copy of any article. Click the **Score** column heading to sort by CVSS score.
- **Findings**: new items grouped by day, with a 30-day chart of activity by severity. Filter by status, software, severity, source, text or CVSS score range (**Score at least** / **Score below**). The chart and **Acknowledge matching new items** follow the active filters.
- **Software**: the watch list. Matching uses the name plus any extra search terms, as whole words, ignoring case. When a **vendor** is set, a CVE is kept only if it names that vendor, comes from that vendor's CNA, or lists the vendor in its CPE data. This stops results like "Windows" pulling in every third-party product that runs on Windows.
- **Owners**: people to notify, and which software each one owns.
- **Sources**: add, edit or turn off sources. Check one now, or use **Check all now**.
- **Emails sent**: every digest. Until SMTP is set up, digests are recorded here instead of being sent.
- **Settings**: scan interval, how many days back to look, how long to keep cached articles, NVD API key, NVD vendor search, SMTP, network proxy.
- **Diagnostics**: for working out why sources fail. Shows the code version, which Python and packages are in use, whether the Windows certificate store is being used, the proxy settings (ThreatMonitor's, the environment variables and Windows'), and how each source is reached. It warns if ThreatMonitor needs restarting after an update or a package is missing. **Check certificate** shows who signed a site's certificate, which reveals whether a proxy is re-signing HTTPS traffic and whether its root certificate is trusted. **Recent requests** logs the last few hundred web requests from scans and tests, with the route, result and time taken. **Report to copy** gathers all of this as text, with passwords hidden.

## Running behind a proxy

If every source fails with connection errors, scans probably need to go through your network's proxy. In **Settings > Network proxy**:

1. Set **Connect to sources** to **Through the proxy below**, enter the **Proxy address** (for example `http://proxy.example.com:8080`), and add a username and password if the proxy asks for a login. Save.
2. Under **Test the connection**, click **Test connection**. It fetches the URL with the saved settings and shows the HTTP status or the error.
3. If the test fails with `certificate verify failed`, the proxy is inspecting HTTPS traffic and re-signing it with your organisation's own root certificate. ThreatMonitor checks certificates against the operating system's certificate store (the one Windows browsers use, via the `truststore` package), so this normally works as long as IT has installed that root certificate on the machine. If it still fails, export the root certificate as a Base-64 (PEM) file, enter its full path in **CA certificate file**, save and test again.

If it still doesn't work, open **Diagnostics**. Use **Check certificate** on a failing source to see which certificate authority the proxy signs with, and copy the report when asking for help.

After updating from an older version, run `.venv\Scripts\pip install -r requirements.txt` again to get `truststore`. Without it, Python's built-in certificate list is used and the Settings page says so. Set the environment variable `THREATMONITOR_SYSTEM_CERTS=0` to use Python's built-in list even when `truststore` is installed.

**Use system proxy settings** (the default) reads the `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` environment variables, or the Windows proxy settings if those are not set. **Directly** ignores both. Hosts listed in **Don't use the proxy for** are reached directly, along with their subdomains. Automatic configuration scripts (PAC files) and proxies that only accept Windows sign-in (NTLM or Kerberos) are not supported. The proxy is used only for downloading sources. Email still goes straight to the SMTP server.

## Caching

Every article a source returns is stored in the `articles` table, and findings link back to it. Feed sources (RSS and CISA KEV) are matched from the cache, so software you add later is checked against articles already downloaded without fetching again. Feeds are requested with `If-None-Match` / `If-Modified-Since`, so an unchanged feed costs one cheap request. Hacker News search results are cached only when the title looks security related. Articles older than the retention period (default 90 days) are pruned unless the source still lists them.

## Sources

A source is somewhere ThreatMonitor looks for news or vulnerabilities. Manage them on the **Sources** page.

### Source types

| Type | What it does | Needs a key? |
| --- | --- | --- |
| RSS / Atom feed | Downloads the feed and matches every recent article against the watch list | No |
| NVD CVE API | Runs a keyword search per search term (and per vendor, if vendor search is on). Records the CVSS score and severity | Optional, recommended |
| CISA KEV catalog | Matches actively exploited CVEs by vendor and product. Marked critical | No |
| Hacker News search | Searches news.ycombinator.com stories through the Algolia API. Keeps only titles with a security signal | No |

### Adding a source

1. Open **Sources** and go to the **Add source** form at the bottom of the page.
2. Enter a **Name**. This is what appears in the Digest and on findings.
3. Choose the **Type**. For a news site, choose **RSS / Atom feed**.
4. Paste the **URL**. For a feed, this is the feed address, not the site's home page. Look for an RSS link on the site, or try adding `/feed/` or `/rss` to its address.
5. Click **Add**, then **Check now** on the new row to test it. **Last check** shows *Working* with the number of items downloaded, or *Failed* with the error.

To change a source, click its name. From there you can rename it, change its URL, turn it off or remove it. Turning a source off keeps its cached articles and findings. Removing it deletes its cached articles, but its findings are kept.

### Example: the current configuration

These are the sources this installation runs with:

| Name | Type | URL | Status |
| --- | --- | --- | --- |
| BleepingComputer | RSS / Atom feed | `https://www.bleepingcomputer.com/feed/` | On |
| Krebs on Security | RSS / Atom feed | `https://krebsonsecurity.com/feed/` | On |
| NVD CVE database | NVD CVE API | `https://services.nvd.nist.gov/rest/json/cves/2.0` | On |
| CISA Known Exploited Vulnerabilities | CISA KEV catalog | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | On |
| The Hacker News | RSS / Atom feed | `https://feeds.feedburner.com/TheHackersNews` | On |

A new installation starts with these five plus **Hacker News (Y Combinator)** (Hacker News search, `https://hn.algolia.com/api/v1/search_by_date`), which has been removed here. See [Hacker News](#hacker-news) below.

For example, to add The Hacker News the way it is set up here:

| Field | Value |
| --- | --- |
| Name | `The Hacker News` |
| Type | RSS / Atom feed |
| URL | `https://feeds.feedburner.com/TheHackersNews` |

### Hacker News

Two different sites have similar names:

- **The Hacker News** (thehackernews.com) is a security news site, and the one used here. Its feed, `https://feeds.feedburner.com/TheHackersNews`, is added as an RSS / Atom feed and returns about the 50 latest articles.
- **Hacker News** (news.ycombinator.com) is Y Combinator's general technology link-sharing site. Most stories are not about security. It is not used here.

If you want Y Combinator's Hacker News as well, it needs no API key or account. There are two ways to add it:

- **Hacker News search** (Hacker News search type, `https://hn.algolia.com/api/v1/search_by_date`). This is a default source on new installations. It searches all stories from the look-back period for each search term and keeps only titles that look security related. Each search term adds one request to every scan.
- **Front page feed** (RSS / Atom feed, `https://news.ycombinator.com/rss`). This lists the current front page stories, about 30 at a time, and every story is matched against the watch list. Stories are not filtered for security topics, so avoid short or common words as search terms, and older stories are found only if they were on the front page when a scan ran.

### NVD API key

The NVD source works without a key, but NVD then allows only 5 requests every 30 seconds, so each search term adds about 6 seconds to a scan. With a key the limit is 50 requests every 30 seconds, and each term takes under a second.

1. Request a free key at <https://nvd.nist.gov/developers/request-an-api-key>. You give an organisation name, an email address and the organisation type.
2. NVD emails you a link. Open it within 7 days to activate and see the key.
3. Paste the key into **Settings > NVD API key**, or into the same field on the NVD source's page, and save. Both fields hold the same key.

No key is set in the current configuration.

**Vendor search** (**Settings > Also search NVD by vendor name**, on by default) also searches NVD for each software entry's vendor. This catches CVEs that name the vendor's product line rather than your exact product, but every CVE from that vendor is then reported against each of its products you watch. For large vendors such as Microsoft, that can be hundreds of findings a week. If an NVD request times out, it is retried a few times, and if the source still fails, it is checked again after a minute, up to 3 times.

### Adding a new source type

To add a source type that is not an RSS feed, write `scrape_<kind>(source, targets, since, settings)` in `scrapers.py` that returns a `FetchResult`, then register it in `SCRAPERS`. It then appears in the Type menu in the UI.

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
