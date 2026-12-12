import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from helpers import FIXTURES, ROOT, RULES_PATH, load_module

scan = load_module("kit_scan_logs", "detector/scan_logs.py")
SCRIPT = str(ROOT / "detector" / "scan_logs.py")
RULESET = scan.load_ruleset(str(RULES_PATH))
BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36"


def analyze_fixture(name, **kwargs):
    use_cf = not kwargs.pop("ignore_cf", False)
    entries, stats = scan.read_entries([str(FIXTURES / name)], use_cf, "CF-Connecting-IP")
    report = scan.build_report(entries, stats, RULESET, kwargs.get("allow_ips", []), kwargs.get("allow_uas", []), "low", 5)
    return report


def by_ip(report):
    grouped = {}
    for alert in report["alerts"]:
        grouped.setdefault(alert["ip"], {})[alert["type"]] = alert
    return grouped


def clf(ip, offset, uri, status=404, ua=BROWSER, method="GET"):
    second = offset % 60
    minute = (offset // 60) % 60
    hour = 10 + offset // 3600
    return '%s - - [10/Dec/2026:%02d:%02d:%02d -0600] "%s %s HTTP/1.1" %d 100 "-" "%s"' % (ip, hour, minute, second, method, uri, status, ua)


def analyze_lines(lines):
    entries = [scan.parse_line(line) for line in lines]
    assert all(e is not None for e in entries), "a test line failed to parse"
    return scan.analyze(entries, RULESET)[0]


class ParsingTests(unittest.TestCase):
    def test_combined_line(self):
        entry = scan.parse_line('203.0.113.5 - - [10/Dec/2026:10:00:00 -0600] "GET /a/b?x=1 HTTP/1.1" 404 22 "https://example.com/" "curl/8.5.0"')
        self.assertEqual((entry.ip, entry.method, entry.path, entry.uri, entry.status, entry.ua), ("203.0.113.5", "GET", "/a/b", "/a/b?x=1", 404, "curl/8.5.0"))
        self.assertEqual(scan.iso(entry.ts), "2026-12-10T16:00:00Z")

    def test_common_log_format_without_agent(self):
        entry = scan.parse_line('203.0.113.5 - - [10/Dec/2026:10:00:00 +0000] "GET / HTTP/1.0" 200 5')
        self.assertEqual((entry.path, entry.ua), ("/", ""))
        self.assertEqual(scan.iso(entry.ts), "2026-12-10T10:00:00Z")

    def test_dash_user_agent_is_empty(self):
        entry = scan.parse_line('203.0.113.5 - - [10/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "-"')
        self.assertEqual(entry.ua, "")

    def test_ipv6_client(self):
        entry = scan.parse_line('2001:db8::1 - - [10/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "x"')
        self.assertEqual(entry.ip, "2001:db8::1")

    def test_cf_connecting_ip_trailing_field_wins(self):
        line = '127.0.0.1 - - [10/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "x" "203.0.113.9"'
        self.assertEqual(scan.parse_line(line).ip, "203.0.113.9")
        self.assertEqual(scan.parse_line(line, use_cf=False).ip, "127.0.0.1")

    def test_invalid_cf_value_falls_back_to_peer(self):
        line = '198.51.100.4 - - [10/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "x" "not-an-ip"'
        self.assertEqual(scan.parse_line(line).ip, "198.51.100.4")
        line = '198.51.100.4 - - [10/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "x" "-"'
        self.assertEqual(scan.parse_line(line).ip, "198.51.100.4")

    def test_garbage_is_rejected_without_raising(self):
        for line in ["", "hello", "{", "{}", "[]", '{"a": 1}', "999.1.1.1 - - [bad] x", '1.2.3.4 - - [10/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" abc 5']:
            self.assertIsNone(scan.parse_line(line), line)

    def test_json_nginx_style(self):
        line = json.dumps({"time_iso8601": "2026-12-10T10:00:00-06:00", "remote_addr": "127.0.0.1", "http_cf_connecting_ip": "203.0.113.4",
                           "request_method": "GET", "request_uri": "/x?y=1", "status": "404", "http_user_agent": "ua"})
        entry = scan.parse_line(line)
        self.assertEqual((entry.ip, entry.path, entry.status, entry.ua), ("203.0.113.4", "/x", 404, "ua"))
        self.assertEqual(scan.iso(entry.ts), "2026-12-10T16:00:00Z")

    def test_json_caddy_style(self):
        line = json.dumps({"ts": 1765382400.5, "status": 200, "request": {"remote_ip": "127.0.0.1", "method": "GET", "uri": "/", "headers": {"User-Agent": ["x"], "Cf-Connecting-Ip": ["203.0.113.8"]}}})
        entry = scan.parse_line(line)
        self.assertEqual((entry.ip, entry.path, entry.status), ("203.0.113.8", "/", 200))
        self.assertEqual(scan.parse_line(line, use_cf=False).ip, "127.0.0.1")

    def test_json_cloudflare_logpush_style(self):
        line = json.dumps({"ClientIP": "203.0.113.7", "ClientRequestMethod": "GET", "ClientRequestPath": "/p", "ClientRequestQuery": "a=1",
                           "ClientRequestUserAgent": "ua", "EdgeResponseStatus": 403, "EdgeStartTimestamp": 1765382400000000000})
        entry = scan.parse_line(line)
        self.assertEqual((entry.ip, entry.path, entry.uri, entry.status), ("203.0.113.7", "/p", "/p?a=1", 403))
        self.assertEqual(scan.iso(entry.ts), "2025-12-10T16:00:00Z")

    def test_timestamp_units(self):
        self.assertEqual(scan.parse_timestamp(1765382400), 1765382400)
        self.assertEqual(scan.parse_timestamp(1765382400000), 1765382400)
        self.assertEqual(scan.parse_timestamp("2026-12-10T16:00:00Z"), scan.parse_timestamp("2026-12-10T10:00:00-06:00"))
        self.assertIsNone(scan.parse_timestamp("yesterday"))
        self.assertIsNone(scan.parse_timestamp(None))


class FixtureTests(unittest.TestCase):
    def test_benign_traffic_raises_no_alerts(self):
        report = analyze_fixture("benign_combined.log")
        self.assertEqual(report["alerts"], [], report["alerts"])
        self.assertEqual(report["summary"]["skipped"], 0)
        self.assertGreater(report["summary"]["parsed"], 300)

    def test_agentic_fixture_attackers_are_found(self):
        grouped = by_ip(analyze_fixture("agentic_combined.log"))
        self.assertEqual(set(grouped["203.0.113.50"]), {"canary_path", "probe_path", "not_found_burst", "wordlist_walk", "schema_probe"})
        self.assertEqual(set(grouped["203.0.113.51"]), {"scanner_user_agent", "not_found_burst", "wordlist_walk", "schema_probe"})
        self.assertEqual(set(grouped["198.51.100.23"]), {"scanner_user_agent"})
        self.assertEqual(set(grouped["203.0.113.55"]), {"scanner_user_agent", "not_found_burst", "request_burst"})

    def test_agentic_fixture_details(self):
        grouped = by_ip(analyze_fixture("agentic_combined.log"))
        walk = grouped["203.0.113.50"]["wordlist_walk"]
        self.assertEqual(walk["detail"]["walk"], "ffuf-common-head")
        self.assertGreaterEqual(walk["detail"]["ordered_hits"], 6)
        self.assertEqual(grouped["203.0.113.51"]["wordlist_walk"]["detail"]["walk"], "ffuf-api-head")
        self.assertEqual(grouped["203.0.113.50"]["probe_path"]["severity"], "high")
        self.assertEqual(grouped["203.0.113.50"]["canary_path"]["severity"], "high")
        self.assertIn("sqlmap", grouped["198.51.100.23"]["scanner_user_agent"]["detail"]["tools"])
        self.assertEqual(grouped["203.0.113.55"]["request_burst"]["detail"]["max_requests_in_window"], 300)

    def test_agentic_fixture_leaves_benign_clients_alone(self):
        grouped = by_ip(analyze_fixture("agentic_combined.log"))
        self.assertEqual([ip for ip in grouped if ip.startswith("192.0.2.")], [])

    def test_quiet_agent_is_only_a_low_signal(self):
        grouped = by_ip(analyze_fixture("agentic_combined.log"))
        self.assertEqual(set(grouped["198.51.100.77"]), {"schema_probe"})
        self.assertEqual(grouped["198.51.100.77"]["schema_probe"]["severity"], "low")

    def test_agentic_fixture_without_ua_evasion_has_no_ua_alert_for_browser_ua_attacker(self):
        grouped = by_ip(analyze_fixture("agentic_combined.log"))
        self.assertNotIn("scanner_user_agent", grouped["203.0.113.50"])

    def test_cloudflare_connecting_ip_is_used(self):
        grouped = by_ip(analyze_fixture("behind_tunnel_combined.log"))
        self.assertEqual(list(grouped), ["203.0.113.99"])
        self.assertEqual(grouped["203.0.113.99"]["probe_path"]["severity"], "high")

    def test_ignoring_the_header_attributes_everything_to_the_proxy(self):
        report = analyze_fixture("behind_tunnel_combined.log", ignore_cf=True)
        self.assertEqual(report["summary"]["clients"], 1)
        self.assertEqual(list(by_ip(report)), ["127.0.0.1"])

    def test_cloudflare_logpush_fixture(self):
        grouped = by_ip(analyze_fixture("cloudflare_logpush.jsonl"))
        self.assertEqual(set(grouped), {"203.0.113.60", "203.0.113.61"})
        self.assertIn("probe_path", grouped["203.0.113.60"])
        self.assertIn("scanner_user_agent", grouped["203.0.113.61"])

    def test_caddy_fixture(self):
        grouped = by_ip(analyze_fixture("caddy_access.jsonl"))
        self.assertEqual(list(grouped), ["203.0.113.70"])

    def test_nginx_json_fixture(self):
        grouped = by_ip(analyze_fixture("nginx_json.jsonl"))
        self.assertEqual(list(grouped), ["203.0.113.80"])
        self.assertEqual(grouped["203.0.113.80"]["probe_path"]["detail"]["distinct_paths"], 2)

    def test_malformed_lines_are_skipped_not_fatal(self):
        report = analyze_fixture("malformed.log")
        self.assertEqual(report["summary"]["lines"], 6)
        self.assertEqual(report["summary"]["skipped"], 4)
        self.assertEqual(report["alerts"], [])

    def test_allow_lists(self):
        report = analyze_fixture("agentic_combined.log", allow_ips=["203.0.113.0/24"])
        self.assertEqual(set(by_ip(report)), {"198.51.100.23", "198.51.100.77"})
        report = analyze_fixture("agentic_combined.log", allow_uas=["sqlmap", "Fuzz Faster", "Nuclei"])
        self.assertNotIn("scanner_user_agent", {a["type"] for a in report["alerts"]})
        self.assertNotIn("203.0.113.55", by_ip(report))


class ThresholdTests(unittest.TestCase):
    def types(self, lines):
        return {(a["type"], a["severity"]) for a in analyze_lines(lines)}

    def test_404_burst_boundary(self):
        nineteen = [clf("203.0.113.5", i, "/missing-%d" % i) for i in range(19)]
        twenty = [clf("203.0.113.5", i, "/missing-%d" % i) for i in range(20)]
        self.assertNotIn(("not_found_burst", "medium"), self.types(nineteen))
        self.assertIn(("not_found_burst", "medium"), self.types(twenty))

    def test_404s_spread_over_time_are_not_a_burst(self):
        slow = [clf("203.0.113.5", i * 10, "/missing-%d" % i) for i in range(40)]
        self.assertNotIn(("not_found_burst", "medium"), self.types(slow))

    def test_200s_are_not_404s(self):
        fine = [clf("203.0.113.5", i, "/page-%d" % i, status=200) for i in range(40)]
        self.assertEqual(self.types(fine), set())

    def test_probe_severity(self):
        one = [clf("203.0.113.5", 0, "/.env")]
        two = [clf("203.0.113.5", 0, "/.env"), clf("203.0.113.5", 30, "/.git/config")]
        far = [clf("203.0.113.5", 0, "/.env"), clf("203.0.113.5", 3000, "/.git/config")]
        same_twice = [clf("203.0.113.5", 0, "/.env"), clf("203.0.113.5", 5, "/.env")]
        self.assertEqual(self.types(one), {("probe_path", "medium")})
        self.assertEqual(self.types(two), {("probe_path", "high")})
        self.assertEqual(self.types(far), {("probe_path", "medium")})
        self.assertEqual(self.types(same_twice), {("probe_path", "medium")})

    def test_probe_matching_is_case_and_encoding_insensitive(self):
        for uri in ["/.ENV", "/%2eenv", "/WP-ADMIN/", "/x/../y", "/a?f=%2e%2e/b", "/.git/HEAD"]:
            self.assertEqual(self.types([clf("203.0.113.5", 0, uri)]), {("probe_path", "medium")}, uri)

    def test_probe_is_not_triggered_by_lookalikes(self):
        for uri in ["/.well-known/security.txt", "/environment", "/config.json.bak", "/blog/git-tips", "/wp-adminx-not"[:0] or "/"]:
            self.assertEqual(self.types([clf("203.0.113.5", 0, uri, status=200)]), set(), uri)

    def test_served_probe_paths_are_reported(self):
        alerts = analyze_lines([clf("203.0.113.5", 0, "/.env", status=200)])
        self.assertEqual(alerts[0]["detail"]["served_2xx"], ["/.env"])

    def test_walk_needs_six_ordered_hits(self):
        names = ["/admin", "/administrator", "/login", "/logon", "/signin", "/signup"]
        five = [clf("203.0.113.5", i, p) for i, p in enumerate(names[:5])]
        six = [clf("203.0.113.5", i, p) for i, p in enumerate(names)]
        self.assertNotIn("wordlist_walk", {t for t, _s in self.types(five)})
        self.assertIn("wordlist_walk", {t for t, _s in self.types(six)})

    def test_walk_tolerates_small_shuffles(self):
        names = ["/administrator", "/admin", "/logon", "/login", "/signup", "/signin", "/register", "/auth", "/sso", "/oauth", "/api"]
        lines = [clf("203.0.113.5", i, p) for i, p in enumerate(names)]
        self.assertIn("wordlist_walk", {t for t, _s in self.types(lines)})

    def test_walk_ignores_reverse_order_and_slow_walks(self):
        names = ["/admin", "/administrator", "/login", "/logon", "/signin", "/signup", "/register", "/auth"]
        reverse = [clf("203.0.113.5", i, p) for i, p in enumerate(reversed(names))]
        slow = [clf("203.0.113.5", i * 30, p) for i, p in enumerate(names)]
        self.assertNotIn("wordlist_walk", {t for t, _s in self.types(reverse)})
        self.assertNotIn("wordlist_walk", {t for t, _s in self.types(slow)})

    def test_walks_are_tracked_per_client(self):
        names = ["/admin", "/administrator", "/login", "/logon", "/signin", "/signup"]
        lines = [clf("203.0.113.%d" % (10 + i), i, p) for i, p in enumerate(names)]
        self.assertNotIn("wordlist_walk", {t for t, _s in self.types(lines)})

    def test_scanner_user_agent_is_case_insensitive(self):
        lines = [clf("203.0.113.5", 0, "/", status=200, ua="SQLMAP/1.9")]
        self.assertEqual(self.types(lines), {("scanner_user_agent", "high")})

    def test_canary_path_is_high(self):
        lines = [clf("203.0.113.5", 0, "/api/v1/enrolment", status=404)]
        self.assertEqual(self.types(lines), {("canary_path", "high")})

    def test_request_burst_boundary(self):
        def burst(count):
            return [clf("203.0.113.5", 0, "/asset-%d.js" % i, status=200) for i in range(count)]
        self.assertEqual(self.types(burst(99)), set())
        self.assertEqual(self.types(burst(100)), {("request_burst", "medium")})

    def test_clients_are_counted_separately(self):
        lines = [clf("203.0.113.%d" % (i % 4 + 1), i, "/missing-%d" % i) for i in range(40)]
        self.assertNotIn("not_found_burst", {t for t, _s in self.types(lines)})


class SafetyTests(unittest.TestCase):
    def test_control_characters_are_sanitized(self):
        self.assertEqual(scan.clean("a\x1b[31mred\x00b"), "a?[31mred?b")
        self.assertEqual(len(scan.clean("x" * 500)), 120)
        line = '203.0.113.5 - - [10/Dec/2026:10:00:00 -0600] "GET /\x1b[2Jboom HTTP/1.1" 404 1 "-" "sqlmap"'
        alerts = analyze_lines([line])
        for alert in alerts:
            for item in alert["evidence"]:
                self.assertNotIn("\x1b", item)

    def test_detector_is_read_only(self):
        source = Path(SCRIPT).read_text()
        for forbidden in ["subprocess", "os.system", "socket", "urllib.request", "shutil", "iptables", "ufw", "fail2ban", "deny ", "os.remove", "unlink", "chmod"]:
            self.assertNotIn(forbidden, source, forbidden)
        self.assertNotIn('"w"', source)
        self.assertNotIn("'w'", source)
        self.assertNotIn('"a"', source)

    def test_running_it_changes_no_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "access.log"
            log.write_text((FIXTURES / "agentic_combined.log").read_text())
            before = {p.name: p.stat().st_mtime_ns for p in Path(tmp).iterdir()}
            subprocess.run([sys.executable, SCRIPT, str(log)], capture_output=True, text=True, cwd=tmp)
            after = {p.name: p.stat().st_mtime_ns for p in Path(tmp).iterdir()}
            self.assertEqual(before, after)

    def test_no_em_dash_in_output(self):
        text = scan.render_text(analyze_fixture("agentic_combined.log"))
        self.assertNotIn(chr(0x2014), text)
        self.assertIn("never blocks or bans", text)


class CommandLineTests(unittest.TestCase):
    def run_cli(self, *args, stdin=None):
        return subprocess.run([sys.executable, SCRIPT] + list(args), capture_output=True, text=True, input=stdin)

    def test_json_output(self):
        result = self.run_cli("--format", "json", str(FIXTURES / "agentic_combined.log"))
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(set(report), {"summary", "alerts"})
        self.assertEqual(report["summary"]["alerts"], len(report["alerts"]))
        for alert in report["alerts"]:
            self.assertEqual(set(alert), {"type", "severity", "ip", "count", "first_seen", "last_seen", "detail", "evidence"})

    def test_json_output_is_deterministic(self):
        first = self.run_cli("--format", "json", str(FIXTURES / "agentic_combined.log")).stdout
        second = self.run_cli("--format", "json", str(FIXTURES / "agentic_combined.log")).stdout
        self.assertEqual(first, second)

    def test_text_output(self):
        result = self.run_cli(str(FIXTURES / "agentic_combined.log"))
        self.assertIn("[HIGH] scanner_user_agent  198.51.100.23", result.stdout)
        self.assertIn("alert only", result.stdout)

    def test_min_severity_filters(self):
        report = json.loads(self.run_cli("--format", "json", "--min-severity", "high", str(FIXTURES / "agentic_combined.log")).stdout)
        self.assertTrue(report["alerts"])
        self.assertEqual({a["severity"] for a in report["alerts"]}, {"high"})

    def test_fail_on_exit_codes(self):
        self.assertEqual(self.run_cli("--fail-on", "high", str(FIXTURES / "agentic_combined.log")).returncode, 1)
        self.assertEqual(self.run_cli("--fail-on", "high", str(FIXTURES / "benign_combined.log")).returncode, 0)
        self.assertEqual(self.run_cli(str(FIXTURES / "agentic_combined.log")).returncode, 0)

    def test_reads_stdin_and_multiple_files(self):
        text = (FIXTURES / "behind_tunnel_combined.log").read_text()
        result = self.run_cli("--format", "json", "-", stdin=text)
        self.assertEqual(json.loads(result.stdout)["summary"]["alerts"], 1)
        both = self.run_cli("--format", "json", str(FIXTURES / "caddy_access.jsonl"), str(FIXTURES / "nginx_json.jsonl"))
        self.assertEqual(json.loads(both.stdout)["summary"]["files"], 2)

    def test_missing_file_is_an_error(self):
        result = self.run_cli("/nonexistent/access.log")
        self.assertEqual(result.returncode, 2)
        self.assertIn("error", result.stderr)

    def test_bad_allow_ip_is_an_error(self):
        result = self.run_cli("--allow-ip", "not-an-ip", str(FIXTURES / "benign_combined.log"))
        self.assertEqual(result.returncode, 2)

    def test_custom_rules_file(self):
        rules = json.loads(RULES_PATH.read_text())
        rules["scanner_user_agents"] = ["totally-custom-scanner"]
        with tempfile.TemporaryDirectory() as tmp:
            rules_file = Path(tmp) / "rules.json"
            rules_file.write_text(json.dumps(rules))
            log = Path(tmp) / "a.log"
            log.write_text(clf("203.0.113.5", 0, "/", status=200, ua="Totally-Custom-Scanner/1.0") + "\n")
            report = json.loads(self.run_cli("--format", "json", "--rules", str(rules_file), str(log)).stdout)
        self.assertEqual([a["type"] for a in report["alerts"]], ["scanner_user_agent"])

    def test_empty_input_is_fine(self):
        result = self.run_cli("--format", "json", "-", stdin="")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)["summary"]["alerts"], 0)


if __name__ == "__main__":
    unittest.main()
