import json
import ssl
import subprocess
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import watch

GOOD = {"Strict-Transport-Security": "max-age=1", "Content-Security-Policy": "frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"}


class Site:
    """A real HTTPS server on this machine whose pages the tests can change."""

    def __init__(self, folder):
        cert, key = folder / "c.pem", folder / "k.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "90", "-keyout", key,
                        "-out", cert, "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
                       check=True, capture_output=True)
        self.cert = cert
        self.headers = dict(GOOD)
        self.fail_next = 0
        self.redirect = None
        self.pages = {"/": ("text/html", "<h1>Bakery</h1>\n<script src=/app.js></script>\n<p>t=1</p>"),
                      "/about.html": ("text/html", "<p>About</p>"), "/app.js": ("text/javascript", "let a=1;")}
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if outer.fail_next > 0:
                    outer.fail_next -= 1
                    self.send_error(503)
                    return
                if outer.redirect and self.path == "/about.html":
                    self.send_response(302)
                    self.send_header("Location", outer.redirect)
                    self.end_headers()
                    return
                if self.path not in outer.pages:
                    self.send_error(404)
                    return
                kind, text = outer.pages[self.path]
                self.send_response(200)
                self.send_header("Content-Type", kind)
                for name, value in outer.headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(text.encode())

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"https://localhost:{self.server.server_port}/"


@pytest.fixture
def setup(tmp_path, monkeypatch):
    monkeypatch.setenv("no_proxy", "localhost,127.0.0.1")
    site = Site(tmp_path)
    monkeypatch.setattr(watch, "CONTEXT", ssl.create_default_context(cafile=str(site.cert)))
    config = {"name": "Bakery", "url": site.url, "pages": ["/about.html"], "expect_text": "Bakery",
              "ignore": [r"t=\d+"], "retry_seconds": 0, "timeout_seconds": 5}

    def run(*argv, **extra):
        (tmp_path / "sites.json").write_text(json.dumps({"sites": [{**config, **extra}]}))
        return watch.main(["--sites", str(tmp_path / "sites.json"), "--data", str(tmp_path / "data"), *argv])

    yield site, run, tmp_path
    site.server.shutdown()


def alerts(folder):
    return (folder / "data/alerts.md").read_text()


def test_clean_site_stays_quiet(setup):
    site, run, folder = setup
    assert run("check") == 0 and run("check") == 0
    site.pages["/"] = ("text/html", site.pages["/"][1].replace("t=1", "t=2"))  # ignored part
    assert run("check") == 0 and alerts(folder) == ""


def test_changed_script_alerts_until_approved(setup):
    site, run, folder = setup
    run("check")
    site.pages["/app.js"] = ("text/javascript", "let a=1;steal();")
    assert run("check") == 1
    first = alerts(folder)
    assert "/app.js changed" in first and "+let a=1;steal();" in first
    assert run("check") == 1 and alerts(folder) == first  # same text, so no repeat notification
    assert run("approve", "bakery") == 0 and run("check") == 0


def test_new_outside_script_and_removed_header(setup):
    site, run, folder = setup
    run("check")
    site.pages["/"] = ("text/html", site.pages["/"][1] + "<script src='https://evil.example/x.js'></script>")
    del site.headers["Content-Security-Policy"]
    assert run("check") == 1
    text = alerts(folder)
    assert "script from evil.example" in text
    assert "Content-Security-Policy" in text and "Clickjacking" in text


def test_down_needs_every_try_to_fail(setup):
    site, run, folder = setup
    run("check")
    site.fail_next = 2
    assert run("check") == 0
    site.fail_next = 3
    assert run("check") == 1 and "down" in alerts(folder)
    site.fail_next = 3
    assert run("approve", "Bakery") == 2


def test_missing_page_defaced_page_and_redirect(setup):
    site, run, folder = setup
    run("check")
    about = site.pages.pop("/about.html")
    site.pages["/"] = ("text/html", "<h1>Hacked</h1>")
    assert run("check") == 1
    assert "HTTP 404" in alerts(folder) and "missing the expected text" in alerts(folder)
    site.pages["/about.html"] = about
    site.redirect = site.url.replace("localhost", "127.0.0.1")
    watch.CONTEXT.check_hostname = False
    run("check")
    assert "redirects to another site" in alerts(folder)


def test_certificate_dates(setup):
    site, run, folder = setup
    assert run("check") == 0
    assert run("check", cert_warn_days=120) == 1 and "certificate expires on" in alerts(folder)


def test_untrusted_certificate(setup, monkeypatch):
    site, run, folder = setup
    monkeypatch.setattr(watch, "CONTEXT", ssl.create_default_context())
    assert run("check") == 1 and "certificate problem" in alerts(folder)


def test_new_page_in_config_joins_baseline(setup):
    site, run, folder = setup
    run("check")
    site.pages["/new.html"] = ("text/html", "new")
    pages = ["/about.html", "/new.html"]
    assert run("check", pages=pages) == 0
    site.pages["/new.html"] = ("text/html", "newer")
    assert run("check", pages=pages) == 1


def test_monthly_report(setup):
    site, run, folder = setup
    home = folder / "data/bakery"
    home.mkdir(parents=True)
    down = json.dumps(["The site is <b>down</b>."])
    rows = ["time_utc,up,ms,cert_expires,alerts", "2026-11-30 23:17,0,9,,[]"]
    rows += [f'2026-12-01 {h:02}:17,1,{100 + h},2027-03-01,[]' for h in range(9)]
    rows += ['2026-12-01 09:17,0,9000,,"' + down.replace('"', '""') + '"', "2026-12-01 10:17,1,100,2027-03-01,[]"]
    (home / "history.csv").write_text("\n".join(rows) + "\n")
    out = folder / "r.html"
    assert run("report", "Bakery", "2026-12", "--out", str(out)) == 0
    page = out.read_text()
    assert "90.9% (10 of 11)" in page and "2026-12-01 10:17" in page
    assert "<b>down</b>" not in page
    assert run("report", "Bakery", "2026-13") == 2 and run("report", "Bakery", "2025-01") == 2


def test_bad_config(tmp_path):
    f = tmp_path / "s.json"
    f.write_text('{"sites": [{"name": "x", "url": "ftp://x"}]}')
    assert watch.main(["--sites", str(f), "--data", str(tmp_path), "check"]) == 2
