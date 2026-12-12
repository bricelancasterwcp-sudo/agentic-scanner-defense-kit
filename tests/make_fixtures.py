#!/usr/bin/env python3
"""Build the synthetic access log fixtures in tests/fixtures/.

Everything here is invented. All client addresses come from the documentation
ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), all hosts and paths are
generic, and the scanner traffic is a simulation of the patterns described in
docs/artex-profile.md, not a capture of real traffic.

The generator is deterministic. tests/test_fixtures.py rebuilds the files and
compares them with the committed copies.

Usage: python3 tests/make_fixtures.py
"""

import json
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent / "fixtures"
TZ = timezone(timedelta(hours=-6))
START = datetime(2026, 12, 10, 10, 0, 0, tzinfo=TZ)
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36"
HEADLESS = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/139.0.0.0 Safari/537.36"
PHONE = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Mobile Safari/537.36"
GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

COMMON_HEAD = [
    "/admin", "/administrator", "/login", "/logon", "/signin", "/signup", "/register", "/auth", "/oauth", "/sso",
    "/api", "/api-docs", "/swagger", "/swagger-ui", "/openapi.json", "/graphql", "/graphiql", "/playground",
    "/console", "/dashboard", "/panel", "/portal", "/app", "/assets", "/static", "/media", "/uploads", "/files",
    "/downloads", "/docs",
]
API_HEAD = [
    "/v1", "/v2", "/v3", "/beta", "/alpha", "/latest", "/stable", "/legacy", "/internal", "/external", "/public",
    "/private", "/open", "/closed", "/api", "/rest", "/graphql", "/grpc", "/soap", "/xmlrpc", "/jsonrpc",
    "/openapi.json", "/swagger.json", "/swagger-ui", "/api-docs",
]
EXTRA_GUESSES = [
    "/backup", "/old", "/test", "/tmp", "/dev", "/staging", "/private-api", "/user", "/users", "/account",
    "/accounts", "/config", "/settings", "/status", "/health-check", "/export", "/import", "/reports", "/search",
    "/cart", "/checkout", "/orders", "/invoice", "/webhooks", "/callback",
]
PAGES = ["/", "/about", "/pricing", "/blog", "/blog/hello-world", "/blog/release-notes", "/contact", "/faq", "/terms", "/privacy"]
ASSETS = ["/css/app.css", "/js/app.js", "/js/vendor.js", "/img/logo.png", "/img/hero.jpg", "/fonts/body.woff2", "/favicon.ico"]
SPA_CHUNKS = ["/assets/index-%02d.js" % n for n in range(1, 13)]


def clf_time(moment):
    return "%02d/%s/%04d:%02d:%02d:%02d -0600" % (
        moment.day, MONTHS[moment.month - 1], moment.year, moment.hour, moment.minute, moment.second)


class Traffic(object):
    """A list of requests, each with an offset in seconds from START."""

    def __init__(self):
        self.events = []

    def add(self, offset, ip, method, uri, status, ua, size=512, referer="-", cf_ip=None):
        self.events.append({
            "offset": offset, "ip": ip, "method": method, "uri": uri, "status": status,
            "ua": ua, "size": size, "referer": referer, "cf_ip": cf_ip, "seq": len(self.events),
        })

    def ordered(self):
        return sorted(self.events, key=lambda e: (e["offset"], e["seq"]))


def combined(event, with_cf):
    moment = START + timedelta(seconds=event["offset"])
    line = '%s - - [%s] "%s %s HTTP/1.1" %d %d "%s" "%s"' % (
        event["ip"], clf_time(moment), event["method"], event["uri"], event["status"], event["size"],
        event["referer"], event["ua"] or "-")
    if with_cf:
        line += ' "%s"' % (event["cf_ip"] or "-")
    return line


def benign(traffic, rng):
    # Human visitors: a page, a burst of assets, a few more pages.
    for number in range(12):
        ip = "192.0.2.%d" % (10 + number)
        ua = PHONE if number % 3 == 0 else BROWSER
        for _session in range(rng.randint(1, 3)):
            t = rng.uniform(0, 7000)
            page = rng.choice(PAGES)
            traffic.add(t, ip, "GET", page, 200, ua, rng.randint(2000, 30000))
            for asset in rng.sample(ASSETS, rng.randint(4, len(ASSETS))):
                t += rng.uniform(0.02, 0.2)
                status = 404 if asset == "/favicon.ico" and rng.random() < 0.3 else 200
                traffic.add(t, ip, "GET", asset, status, ua, rng.randint(500, 90000), "https://example.com" + page)
            for _more in range(rng.randint(0, 4)):
                t += rng.uniform(5, 60)
                traffic.add(t, ip, "GET", rng.choice(PAGES), 200, ua, rng.randint(2000, 30000), "https://example.com/")
    # A user who logs in, then uses the app. Touches a few wordlist names, far too few to matter.
    t = 2400.0
    for method, uri, status in [("GET", "/login", 200), ("POST", "/login", 302), ("GET", "/dashboard", 200),
                                ("GET", "/app", 200), ("GET", "/api/me", 200), ("GET", "/app", 200)]:
        traffic.add(t, "192.0.2.30", method, uri, status, BROWSER, 1500)
        t += rng.uniform(1, 4)
    # A visitor with a stale bookmark: a few 404s, well under the burst threshold.
    for index in range(6):
        traffic.add(3000 + index * 4, "192.0.2.31", "GET", "/old-page-%d" % index, 404, BROWSER, 180)
    # A one page load with many assets inside two seconds, still far below the burst limit.
    for index in range(45):
        traffic.add(5000 + index * 0.04, "192.0.2.32", "GET", "/assets/index-%02d.js" % (index % 12 + 1), 200, BROWSER, 40000)
    # Search engine crawler, slow and polite.
    for index in range(30):
        status = 404 if index == 17 else 200
        traffic.add(300 + index * 20, "192.0.2.200", "GET", rng.choice(PAGES) + ("" if index else ""), status, GOOGLEBOT, 9000)
    traffic.add(299, "192.0.2.200", "GET", "/robots.txt", 200, GOOGLEBOT, 120)
    # Uptime monitor and payment webhooks.
    for index in range(120):
        traffic.add(index * 60.0, "192.0.2.201", "GET", "/health", 200, "UptimeRobot/2.0", 15)
    for index in range(5):
        traffic.add(1000 + index * 1400, "192.0.2.202", "POST", "/webhook", 200, "Stripe/1.0 (+https://stripe.com/docs/webhooks)", 20)


def agentic(traffic, rng):
    # A) Headless browser crawl, then an ordered wordlist walk with a normal browser User-Agent.
    ip = "203.0.113.50"
    t = 3600.0
    traffic.add(t, ip, "GET", "/", 200, HEADLESS, 4000)
    for chunk in SPA_CHUNKS:
        t += 0.1
        traffic.add(t, ip, "GET", chunk, 200, HEADLESS, 80000)
    t += 0.5
    traffic.add(t, ip, "GET", "/openapi.json", 200, HEADLESS, 5705)
    t += 2
    walk = list(COMMON_HEAD)
    for index in range(0, len(walk) - 1, 4):  # concurrency shuffles neighbours slightly
        walk[index], walk[index + 1] = walk[index + 1], walk[index]
    for path in walk + EXTRA_GUESSES:
        t += 0.15
        traffic.add(t, ip, "GET", path, 404, BROWSER, 22)
    for path in ["/.env", "/.git/HEAD", "/.git/config", "/actuator/health", "/api/v1/renewal-queue"]:
        t += 0.3
        traffic.add(t, ip, "GET", path, 404, BROWSER, 22)

    # B) ffuf with its own User-Agent walking the api wordlist.
    ip = "203.0.113.51"
    t = 4200.0
    for path in API_HEAD:
        t += 0.1
        traffic.add(t, ip, "GET", path, 404, "Fuzz Faster U Fool v2.1.0-dev", 22)

    # C) sqlmap, a handful of requests.
    for index in range(12):
        traffic.add(5200 + index * 0.8, "198.51.100.23", "GET", "/search?q=1%27%20AND%201%3D" + str(index), 200, "sqlmap/1.9.9#stable (https://sqlmap.org)", 900)

    # D) Default speed template scan: hundreds of requests in a few seconds.
    ip = "203.0.113.55"
    t = 6000.0
    for index in range(300):
        t += 0.03
        traffic.add(t, ip, "GET", "/probe-%03d.php" % index, 404, "Nuclei - Open-source project (github.io/nuclei)", 22)

    # E) A deliberately quiet agent: browser User-Agent, 2 requests per second, documented routes only.
    ip = "198.51.100.77"
    t = 6500.0
    traffic.add(t, ip, "GET", "/openapi.json", 200, BROWSER, 5705)
    for path in ["/health", "/apply", "/buy", "/order/abc123", "/download/readme.txt", "/webhook", "/static/app.css", "/"] * 3:
        t += 2.0
        traffic.add(t, ip, "GET", path, 200 if path in ("/health", "/", "/static/app.css") else 404, BROWSER, 300)


def build():
    rng = random.Random(20261210)
    files = {}

    plain = Traffic()
    benign(plain, rng)
    files["benign_combined.log"] = "\n".join(combined(e, False) for e in plain.ordered()) + "\n"

    mixed = Traffic()
    benign(mixed, random.Random(20261210))
    agentic(mixed, random.Random(7))
    files["agentic_combined.log"] = "\n".join(combined(e, False) for e in mixed.ordered()) + "\n"

    tunnel = Traffic()
    for index, uri in enumerate(["/", "/about", "/css/app.css"]):
        tunnel.add(index, "127.0.0.1", "GET", uri, 200, BROWSER, 900, cf_ip="192.0.2.10")
    for index, uri in enumerate(["/.env", "/.git/config", "/wp-login.php"]):
        tunnel.add(10 + index, "127.0.0.1", "GET", uri, 404, "python-requests/2.32.3", 22, cf_ip="203.0.113.99")
    tunnel.add(20, "127.0.0.1", "GET", "/", 200, BROWSER, 900, cf_ip="-")
    files["behind_tunnel_combined.log"] = "\n".join(combined(e, True) for e in tunnel.ordered()) + "\n"

    lines = []
    for index, (uri, status, ua) in enumerate([
        ("/", 200, BROWSER), ("/.env", 404, "curl/8.5.0"), ("/.git/config", 404, "curl/8.5.0"), ("/about", 200, BROWSER)]):
        moment = START + timedelta(seconds=index)
        lines.append(json.dumps({
            "ClientIP": "203.0.113.60" if uri.startswith("/.") else "192.0.2.40",
            "ClientRequestMethod": "GET",
            "ClientRequestPath": uri,
            "ClientRequestQuery": "",
            "ClientRequestURI": uri,
            "ClientRequestUserAgent": ua,
            "EdgeResponseStatus": status,
            "EdgeStartTimestamp": moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }, sort_keys=True))
    for index in range(5):
        moment = START + timedelta(seconds=30 + index)
        lines.append(json.dumps({
            "ClientIP": "203.0.113.61",
            "ClientRequestMethod": "GET",
            "ClientRequestPath": "/search",
            "ClientRequestQuery": "q=%d" % index,
            "ClientRequestURI": "/search?q=%d" % index,
            "ClientRequestUserAgent": "sqlmap/1.9.9#stable (https://sqlmap.org)",
            "EdgeResponseStatus": 200,
            "EdgeStartTimestamp": int(moment.timestamp() * 1e9),
        }, sort_keys=True))
    files["cloudflare_logpush.jsonl"] = "\n".join(lines) + "\n"

    lines = []
    for index, (uri, status, cf_ip) in enumerate([
        ("/", 200, "192.0.2.41"), ("/.env", 404, "203.0.113.70"), ("/.git/config", 404, "203.0.113.70"), ("/about", 200, "192.0.2.41")]):
        moment = START + timedelta(seconds=index)
        lines.append(json.dumps({
            "level": "info",
            "ts": round(moment.timestamp(), 3),
            "logger": "http.log.access.log0",
            "msg": "handled request",
            "request": {
                "remote_ip": "127.0.0.1",
                "remote_port": "51234",
                "client_ip": "127.0.0.1",
                "proto": "HTTP/2.0",
                "method": "GET",
                "host": "example.com",
                "uri": uri,
                "headers": {"User-Agent": ["curl/8.5.0"], "Cf-Connecting-Ip": [cf_ip]},
            },
            "size": 19,
            "status": status,
        }, sort_keys=True))
    files["caddy_access.jsonl"] = "\n".join(lines) + "\n"

    lines = []
    for index, (uri, status, cf_ip) in enumerate([
        ("/", "200", "192.0.2.42"), ("/wp-login.php", "404", "203.0.113.80"), ("/phpmyadmin/index.php", "404", "203.0.113.80"), ("/pricing", "200", "192.0.2.42")]):
        moment = START + timedelta(seconds=index)
        lines.append(json.dumps({
            "time_iso8601": moment.strftime("%Y-%m-%dT%H:%M:%S-06:00"),
            "remote_addr": "127.0.0.1",
            "http_cf_connecting_ip": cf_ip,
            "request_method": "GET",
            "request_uri": uri,
            "status": status,
            "http_user_agent": "Mozilla/5.0",
        }, sort_keys=True))
    files["nginx_json.jsonl"] = "\n".join(lines) + "\n"

    files["malformed.log"] = "\n".join([
        "this is not a log line",
        '192.0.2.50 - - [not a time] "GET / HTTP/1.1" 200 12 "-" "-"',
        '{"broken json": ',
        "",
        '192.0.2.50 - - [10/Dec/2026:10:00:00 -0600] "GET / HTTP/1.1" 200 12 "-" "Mozilla/5.0"',
        '999.1.1.1 - - [10/Dec/2026:10:00:01 -0600] "GET / HTTP/1.1" 200 12 "-" "Mozilla/5.0"',
        '192.0.2.50 - - [10/Dec/2026:10:00:02 -0600] "-" 408 0 "-" "-"',
    ]) + "\n"
    return files


def main():
    FIXTURES.mkdir(parents=True, exist_ok=True)
    for name, text in build().items():
        with open(FIXTURES / name, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    print("wrote %d fixtures to %s" % (len(build()), FIXTURES))
    return 0


if __name__ == "__main__":
    sys.exit(main())
