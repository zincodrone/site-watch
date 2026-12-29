#!/usr/bin/env python3
"""Site watch: uptime, certificates, security headers, and unexpected changes for small static sites.

  python watch.py check                          check every site in sites.json
  python watch.py approve "Site name"            accept the site as it is now (after a planned update)
  python watch.py report "Site name" 2026-12     write a monthly client report

Exit codes: 0 = all clear, 1 = at least one alert, 2 = could not run.
Uses only the Python standard library. It only requests public pages, and never logs in or changes a site.
"""
import argparse
import csv
import difflib
import hashlib
import html
import json
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urldefrag, urljoin, urlsplit

AGENT = "SiteWatch/1.0 (monitoring requested by the site owner)"
MAX_BYTES = 5_000_000
CONTEXT = ssl.create_default_context()
HEADERS = {
    "strict-transport-security": "Strict-Transport-Security",
    "content-security-policy": "Content-Security-Policy",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "frame-protection": "Clickjacking protection (X-Frame-Options or frame-ancestors)",
}


class WatchError(Exception):
    """The check could not run at all."""


# ---------- fetching ----------

def fetch(url, timeout):
    """Return status, final URL, headers, body, and error text."""
    request = urllib.request.Request(url, headers={"User-Agent": AGENT, "Cache-Control": "no-cache"})
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=CONTEXT))
    try:
        with opener.open(request, timeout=timeout) as reply:
            return {"status": reply.status, "url": reply.url, "headers": reply.headers,
                    "body": reply.read(MAX_BYTES), "error": ""}
    except urllib.error.HTTPError as exc:
        with exc:
            return {"status": exc.code, "url": exc.url, "headers": exc.headers, "body": b"",
                    "error": f"returned HTTP {exc.code}"}
    except Exception as exc:  # any network failure means the page could not be loaded
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, ssl.SSLCertVerificationError):
            text = f"certificate problem: {reason.verify_message}"
        elif isinstance(reason, TimeoutError):
            text = "did not respond in time"
        else:
            text = f"could not be loaded ({type(reason).__name__})"
        return {"status": 0, "url": url, "headers": {}, "body": b"", "error": text}


def fetch_with_retry(url, site):
    """Only call something down after several failed tries. 4xx answers are definite, except 429."""
    for attempt in range(site["tries"]):
        reply = fetch(url, site["timeout_seconds"])
        if not reply["error"] or (400 <= reply["status"] < 500 and reply["status"] != 429):
            break
        if attempt + 1 < site["tries"]:
            time.sleep(site["retry_seconds"])
    return reply


def cert_expiry(host, port, timeout):
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with CONTEXT.wrap_socket(raw, server_hostname=host) as secure:
            seconds = ssl.cert_time_to_seconds(secure.getpeercert()["notAfter"])
    return datetime.fromtimestamp(seconds, timezone.utc)


# ---------- reading pages ----------

class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.found = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "script" and attrs.get("src"):
            self.found.append(("script", attrs["src"]))
        elif tag == "link" and "stylesheet" in (attrs.get("rel") or "").lower() and attrs.get("href"):
            self.found.append(("style", attrs["href"]))
        elif tag == "iframe" and attrs.get("src"):
            self.found.append(("frame", attrs["src"]))


def host_of(url):
    return (urlsplit(url).netloc or "").lower().removeprefix("www.")


def snapshot(reply, ignore):
    """Hash a file. Text also keeps its lines, so changes can be shown."""
    kind = (reply["headers"].get("Content-Type") or "").lower()
    if not any(word in kind for word in ("text", "javascript", "json", "xml")):
        return {"hash": hashlib.sha256(reply["body"]).hexdigest(), "lines": None}
    text = reply["body"].decode("utf-8", errors="replace").replace("\r\n", "\n")
    for pattern in ignore:
        text = re.sub(pattern, "", text)
    return {"hash": hashlib.sha256(text.encode()).hexdigest(), "lines": text.split("\n")}


def change_summary(old, new, limit=12):
    if old["lines"] is None or new["lines"] is None:
        return []
    diff = [line for line in difflib.unified_diff(old["lines"], new["lines"], lineterm="", n=0)
            if line[:1] in "+-" and line[:3] not in ("+++", "---")]
    shown = [line if len(line) <= 160 else line[:157] + "..." for line in diff[:limit]]
    return shown + ([f"... {len(diff) - limit} more changed lines"] if len(diff) > limit else [])


def headers_present(headers):
    present = {name for name in HEADERS if name != "frame-protection" and headers.get(name)}
    if headers.get("X-Frame-Options") or "frame-ancestors" in (headers.get("Content-Security-Policy") or ""):
        present.add("frame-protection")
    return present


# ---------- checking a site ----------

def collect(site):
    """Look at the site as it is now."""
    base, now = site["url"], {"pages": {}, "outside": set(), "headers": set(), "errors": {}, "redirects": {}}
    started = time.monotonic()
    home = fetch_with_retry(base, site)
    now["ms"] = round((time.monotonic() - started) * 1000)
    now["up"] = not home["error"]
    now["home_error"] = home["error"]
    if not now["up"]:
        return now
    if site["expect_text"] and site["expect_text"] not in home["body"].decode("utf-8", errors="replace"):
        now["errors"][base] = f"is missing the expected text \"{site['expect_text']}\""
    now["headers"] = headers_present(home["headers"])

    queue = [base] + [urljoin(base, page) for page in site["pages"]]
    seen, assets, first = set(), [], {base: home}
    page_urls = set(queue)
    while queue:
        url = queue.pop(0)
        if url in seen:
            continue
        seen.add(url)
        reply = first.get(url) or fetch_with_retry(url, site)
        if reply["error"]:
            now["errors"][url] = reply["error"]
            continue
        if host_of(reply["url"]) != host_of(base):
            now["redirects"][url] = reply["url"]
            continue
        now["pages"][url] = snapshot(reply, site["ignore"])
        if url in page_urls and "html" in (reply["headers"].get("Content-Type") or "").lower():
            parser = Links()
            parser.feed(reply["body"].decode("utf-8", errors="replace"))
            for kind, link in parser.found:
                full = urldefrag(urljoin(reply["url"], link))[0]
                if not full.startswith(("http://", "https://")):
                    continue
                if host_of(full) != host_of(base):
                    now["outside"].add(f"{kind} from {host_of(full)}")
                elif kind != "frame":
                    assets.append(full)
        if not queue:
            queue, assets = assets, []
    return now


def check_cert(site, alerts, notices):
    parts = urlsplit(site["url"])
    if parts.scheme != "https":
        alerts.append({"text": "The site is not using HTTPS.", "detail": []})
        return None
    try:
        expires = cert_expiry(parts.hostname, parts.port or 443, site["timeout_seconds"])
    except (OSError, KeyError, ValueError):
        notices.append("The certificate date could not be read this time.")
        return None
    if expires - datetime.now(timezone.utc) < timedelta(days=site["cert_warn_days"]):
        alerts.append({"text": f"The certificate expires on {expires:%Y-%m-%d}.", "detail": []})
    return f"{expires:%Y-%m-%d}"


def compare(site, now, baseline):
    alerts, notices = [], []
    if not now["up"]:
        return [{"text": f"The site is down: the home page {now['home_error']}.", "detail": []}], notices, None
    expires = check_cert(site, alerts, notices)
    for url, error in now["errors"].items():
        alerts.append({"text": f"{url} {error}.", "detail": []})
    for url, target in now["redirects"].items():
        alerts.append({"text": f"{url} now redirects to another site: {host_of(target)}.", "detail": []})
    if baseline:
        for url, new in now["pages"].items():
            old = baseline["pages"].get(url)
            if old is None:
                (notices.append(f"New file being watched: {url}") if url in configured(site) else
                 alerts.append({"text": f"New script or style file: {url}.", "detail": []}))
            elif old["hash"] != new["hash"]:
                alerts.append({"text": f"{url} changed.", "detail": change_summary(old, new)})
        for item in sorted(now["outside"] - set(baseline["outside"])):
            alerts.append({"text": f"New outside content: {item}.", "detail": []})
        for name in sorted(set(baseline["headers"]) - now["headers"]):
            alerts.append({"text": f"Security header removed: {HEADERS[name]}.", "detail": []})
    for name in HEADERS:
        if name not in now["headers"] and not (baseline and name in baseline["headers"]):
            notices.append(f"Security header not set: {HEADERS[name]}")
    return alerts, notices, expires


def configured(site):
    return {site["url"]} | {urljoin(site["url"], page) for page in site["pages"]}


# ---------- saved data ----------

def slug(name):
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def load_sites(path):
    defaults = {"pages": [], "expect_text": "", "ignore": [], "cert_warn_days": 14,
                "tries": 3, "retry_seconds": 20, "timeout_seconds": 20}
    try:
        entries = json.loads(Path(path).read_text(encoding="utf-8-sig"))["sites"]
        sites = [{**defaults, **entry} for entry in entries]
        for site in sites:
            if not slug(site["name"]) or urlsplit(site["url"]).scheme not in ("http", "https"):
                raise WatchError(f"Each site needs a name and an http(s) address: {site}")
            if not urlsplit(site["url"]).path:
                site["url"] += "/"
            for pattern in site["ignore"]:
                re.compile(pattern)
    except (OSError, ValueError, KeyError, TypeError, re.error) as exc:
        raise WatchError(f"Could not read {path}: {exc!r}")
    if not sites:
        raise WatchError("No sites are listed.")
    if len({slug(s["name"]) for s in sites}) != len(sites):
        raise WatchError("Site names must be different from each other.")
    return sites


def pick(sites, name):
    for site in sites:
        if slug(site["name"]) == slug(name):
            return site
    raise WatchError(f"No site named '{name}'. Known sites: {', '.join(s['name'] for s in sites)}")


def save_baseline(folder, now):
    folder.mkdir(parents=True, exist_ok=True)
    data = {"approved": f"{datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC", "pages": now["pages"],
            "outside": sorted(now["outside"]), "headers": sorted(now["headers"])}
    (folder / "baseline.json").write_text(json.dumps(data, indent=1, sort_keys=True), encoding="utf-8")


def load_baseline(folder):
    path = folder / "baseline.json"
    try:
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None
    except ValueError as exc:
        raise WatchError(f"{path} is damaged: {exc}")


def add_history(folder, now, alerts, expires):
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "history.csv"
    fresh = not path.exists()
    with open(path, "a", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        if fresh:
            writer.writerow(["time_utc", "up", "ms", "cert_expires", "alerts"])
        writer.writerow([f"{datetime.now(timezone.utc):%Y-%m-%d %H:%M}", int(now["up"]), now["ms"],
                         expires or "", json.dumps([a["text"] for a in alerts])])


# ---------- commands ----------

def command_check(sites, data):
    data.mkdir(parents=True, exist_ok=True)
    sections = []
    for site in sites:
        folder = data / slug(site["name"])
        baseline, now = load_baseline(folder), collect(site)
        alerts, notices, expires = compare(site, now, baseline)
        if baseline is None and now["up"] and not now["errors"] and not now["redirects"]:
            save_baseline(folder, now)
            notices.insert(0, "First check: the site as it is now was saved as the approved version. Look it over.")
        elif baseline and now["up"]:
            added = [url for url in now["pages"] if url in configured(site) and url not in baseline["pages"]]
            if added:
                baseline["pages"].update({url: now["pages"][url] for url in added})
                (folder / "baseline.json").write_text(json.dumps(baseline, indent=1, sort_keys=True),
                                                      encoding="utf-8")
        add_history(folder, now, alerts, expires)
        print(f"{'ALERT' if alerts else 'OK   '}  {site['name']}"
              + (f"  ({now['ms']} ms, certificate until {expires or 'unknown'})" if now["up"] else ""))
        for alert in alerts:
            print(f"       ! {alert['text']}")
            for line in alert["detail"]:
                print(f"           {line}")
        for notice in notices:
            print(f"       - {notice}")
        if alerts:
            section = [f"## {site['name']}", ""]
            for alert in alerts:
                section.append(f"- {alert['text']}")
                if alert["detail"]:
                    # indented block, so page content cannot act as formatting or mentions
                    section += [""] + ["      " + line for line in alert["detail"]] + [""]
            sections.append("\n".join(section))
    # No timestamps here: this file only changes when the alerts themselves change.
    (data / "alerts.md").write_text("\n\n".join(sections) + "\n" if sections else "", encoding="utf-8")
    return 1 if sections else 0


def command_approve(site, data):
    now = collect(site)
    if not now["up"] or now["errors"] or now["redirects"]:
        raise WatchError("Not approved: the site is down, or some pages have errors. Fix those first.")
    save_baseline(data / slug(site["name"]), now)
    print(f"Approved {len(now['pages'])} files for {site['name']}. Future checks compare against this version.")
    return 0


def command_report(site, data, month, out):
    if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", month):
        raise WatchError("Write the month as YYYY-MM, such as 2026-12.")
    path = data / slug(site["name"]) / "history.csv"
    if not path.exists():
        raise WatchError("There is no history for this site yet.")
    with open(path, newline="", encoding="utf-8") as handle:
        rows = [row for row in csv.DictReader(handle) if row["time_utc"].startswith(month)]
    if not rows:
        raise WatchError(f"No checks were recorded in {month}.")

    up = [row for row in rows if row["up"] == "1"]
    events, active = [], {}
    for row in rows:
        texts = json.loads(row["alerts"])
        for text in texts:
            if text not in active:
                active[text] = [row["time_utc"], "", text]
                events.append(active[text])
        for text in [t for t in active if t not in texts]:
            active.pop(text)[1] = row["time_utc"]
    times = sorted(int(row["ms"]) for row in up)
    cert = next((row["cert_expires"] for row in reversed(rows) if row["cert_expires"]), "Unknown")
    # round down, so 99.96% never reads as 100%
    share = f"{int(len(up) / len(rows) * 1000) / 10:.1f}%"
    facts = [("Checks that found the site up", f"{share} ({len(up):,} of {len(rows):,})"),
             ("Typical response time", f"{times[len(times) // 2]:,} ms" if times else "None"),
             ("Certificate valid until", cert), ("Alerts this month", str(len(events)))]
    esc = lambda value: html.escape(str(value))
    body = "".join(f"<tr><td>{esc(a)}</td><td>{esc(b) or 'Still open'}</td><td>{esc(c)}</td></tr>"
                   for a, b, c in events)
    log = ("<div class=scroll><table><thead><tr><th>First seen (UTC)</th><th>Cleared (UTC)</th><th>What happened</th>"
           f"</tr></thead><tbody>{body}</tbody></table></div>") if events else "<p>No alerts this month.</p>"
    title = f"{datetime.strptime(month, '%Y-%m'):%B %Y}"
    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(site['name'])}: {title} website report</title>
<style>
body{{font:16px/1.5 system-ui,sans-serif;color:#1d2733;background:#fff;max-width:820px;margin:0 auto;padding:32px 20px}}
h1{{font-size:1.6rem;margin:0 0 4px}} h2{{font-size:1.15rem;margin:32px 0 8px}}
.scroll{{overflow-x:auto}} table{{border-collapse:collapse;width:100%;font-size:.95rem}}
th,td{{text-align:left;padding:9px 10px;border-bottom:1px solid #dde3e9;vertical-align:top;overflow-wrap:anywhere}}
thead th{{background:#f3f6f8}} .facts th{{width:45%;font-weight:500}} .facts td{{font-weight:600}}
</style></head><body>
<h1>{esc(site['name'])}</h1><div>Website report for {title}</div>
<h2>Summary</h2><table class="facts">{''.join(f'<tr><th>{esc(a)}</th><td>{esc(b)}</td></tr>' for a, b in facts)}</table>
<h2>Alerts</h2>{log}
<h2>About this report</h2>
<p>The site was checked at intervals, so a short outage between checks may not appear. Checks cover public pages only
and do not replace backups, malware scanning, or a security audit.</p>
</body></html>"""
    target = Path(out or f"{slug(site['name'])}-{month}.html")
    target.write_text(page, encoding="utf-8")
    print(f"Report: {target}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Watch small static websites.")
    parser.add_argument("--sites", default="sites.json")
    parser.add_argument("--data", default="data")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check", help="check every site")
    commands.add_parser("approve", help="accept a site as it is now").add_argument("name")
    report = commands.add_parser("report", help="write a monthly client report")
    report.add_argument("name")
    report.add_argument("month", help="YYYY-MM")
    report.add_argument("--out")
    args = parser.parse_args(argv)
    try:
        sites, data = load_sites(args.sites), Path(args.data)
        if args.command == "check":
            return command_check(sites, data)
        site = pick(sites, args.name)
        if args.command == "approve":
            return command_approve(site, data)
        return command_report(site, data, args.month, args.out)
    except (WatchError, OSError) as exc:
        print(f"Could not run: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
