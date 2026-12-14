"""Deployment verifier tests. Cloudflare responses are fixtures. No live calls."""

import ast
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from urllib.parse import urlsplit

from helpers import ROOT, load_module, load_rules

verify = load_module("kit_verify", "scripts/verify_deploy.py")
generate = load_module("kit_generate_for_verify", "scripts/generate.py")

FIXTURES = ROOT / "tests" / "fixtures" / "cloudflare"
ZONE_ID = "a" * 32
MARKER = "leak-marker-zz"

# Expected rules for the recorded fixtures. Live rules are matched by expression,
# not by the ref Cloudflare assigns in the dashboard.
RECORDED_CUSTOM = [
    {
        "ref": "kit_probe_paths",
        "description": "Block secret, backup and CMS probe paths",
        "expression": '(lower(http.request.uri.path) in {"/.env"})',
        "action": "block",
        "enabled": True,
    },
    {
        "ref": "kit_scanner_user_agents",
        "description": "Block named scanner user agents",
        "expression": '(lower(http.user_agent) contains "sqlmap")',
        "action": "block",
        "enabled": True,
    },
    {
        "ref": "kit_route_allowlist",
        "description": "Challenge anything outside the known routes on API hosts",
        "expression": '(http.host eq "api.example.com")',
        "action": "managed_challenge",
        "enabled": True,
    },
]
RECORDED_RATE = {
    "ref": "kit_rate_limit",
    "description": "Per IP request rate limit",
    "expression": 'http.host eq "example.com"',
    "action": "block",
    "enabled": True,
    "ratelimit": {
        "characteristics": ["cf.colo.id", "ip.src"],
        "period": 10,
        "requests_per_period": 100,
        "mitigation_timeout": 10,
    },
}

_ORIGINAL_HTTP_GET = verify.http_get
_ORIGINAL_CONNECT = verify.socket.create_connection


def _explode(*_args, **_kwargs):
    raise AssertionError("live network")


def setUpModule():
    verify.http_get = _explode
    verify.socket.create_connection = _explode


def tearDownModule():
    verify.http_get = _ORIGINAL_HTTP_GET
    verify.socket.create_connection = _ORIGINAL_CONNECT


def write_zones(zones):
    handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump({"zones": zones}, handle)
    handle.close()
    return handle.name


def run_main(args, env, transport=None, connect=None):
    stdout = io.StringIO()
    stderr = io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = verify.main(list(args), env=env, transport=transport, connect=connect)
    return code, stdout.getvalue(), stderr.getvalue()


def example_zone(**overrides):
    zone = {
        "name": "example.com",
        "id": ZONE_ID,
        "keep_rules": ["country block"],
        "probe_url": "https://example.com",
        "origin": "203.0.113.10:443",
    }
    zone.update(overrides)
    return zone


def statuses(conditions):
    return {row["type"]: row for row in conditions}


def api_body(phase, rules):
    payload = {
        "success": True,
        "errors": [],
        "messages": [],
        "result": {
            "id": "1" * 32,
            "name": "default",
            "kind": "zone",
            "phase": phase,
            "version": "1",
            "rules": rules,
        },
    }
    return json.dumps(payload).encode("utf-8")


def as_live(rule, index):
    live = {
        "id": "%032x" % (index + 1),
        "version": "1",
        "action": rule["action"],
        "expression": rule["expression"],
        "description": rule["description"],
        "ref": "%032x" % (index + 1),
        "logging": {"enabled": False},
    }
    if index != 0:
        live["enabled"] = True
    if "ratelimit" in rule:
        live["ratelimit"] = dict(rule["ratelimit"])
    return live


class ReadOnlyTests(unittest.TestCase):
    def test_source_has_no_write_methods(self):
        source = (ROOT / "scripts" / "verify_deploy.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        banned = {"PUT", "POST", "PATCH", "DELETE"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if node.value.upper() in banned:
                    self.fail("write method %s at line %d" % (node.value, node.lineno))
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Attribute):
                name = func.attr
            elif isinstance(func, ast.Name):
                name = func.id
            else:
                name = None
            if name == "request":
                self.assertTrue(node.args, "request() call without arguments")
                method = node.args[0]
                self.assertIsInstance(method, ast.Constant)
                self.assertEqual(method.value, "GET")
            for keyword in node.keywords:
                if keyword.arg == "data":
                    self.fail("request data keyword at line %d" % node.lineno)
                if keyword.arg == "method":
                    self.assertIsInstance(keyword.value, ast.Constant)
                    self.assertEqual(keyword.value.value, "GET")
                if keyword.arg == "body":
                    self.assertIsInstance(keyword.value, ast.Constant)
                    self.assertIsNone(keyword.value.value)

    def test_write_methods_never_reach_the_transport(self):
        def transport(_url, _headers, _timeout):
            raise AssertionError("transport called")

        for method in ("PUT", "POST", "PATCH", "DELETE"):
            with self.assertRaises(RuntimeError):
                verify.request(method, "https://api.cloudflare.com/client/v4/zones", {}, 1, transport, 10)

    def test_client_refuses_anything_but_phase_entrypoint_gets(self):
        def transport(_url, _headers, _timeout):
            raise AssertionError("transport called")

        client = verify.CloudflareClient(MARKER, transport=transport, timeout=1)
        for path in (
            "/zones",
            "/zones/%s/rulesets" % ZONE_ID,
            "/accounts/%s/rulesets/phases/http_request_firewall_custom/entrypoint" % ZONE_ID,
            "https://evil.example/zones/%s/rulesets/phases/http_ratelimit/entrypoint" % ZONE_ID,
        ):
            with self.assertRaises(RuntimeError):
                client.get_json(path)

    def test_entrypoint_get_sends_the_token_only_to_cloudflare(self):
        seen = []

        def transport(url, headers, timeout):
            seen.append((url, dict(headers), timeout))
            return 404, b"{}"

        client = verify.CloudflareClient(MARKER, transport=transport, timeout=5)
        path = "/zones/%s/rulesets/phases/http_ratelimit/entrypoint" % ZONE_ID
        with self.assertRaises(verify.CloudflareError):
            client.get_json(path)
        self.assertEqual(len(seen), 1)
        url, headers, timeout = seen[0]
        self.assertEqual(url, "https://api.cloudflare.com/client/v4" + path)
        self.assertEqual(headers["Authorization"], "Bearer " + MARKER)
        self.assertEqual(timeout, 5)
        self.assertIsNotNone(verify.ENTRYPOINT_PATH.match(path))

    def test_transport_errors_do_not_print_the_token(self):
        def transport(_url, headers, _timeout):
            raise OSError("failed " + headers["Authorization"])

        zone_path = write_zones([example_zone()])
        self.addCleanup(lambda: Path(zone_path).unlink())
        code, stdout, stderr = run_main(
            ["--zones", zone_path],
            {"CLOUDFLARE_API_TOKEN": MARKER},
            transport=transport,
        )
        self.assertEqual(code, 1)
        self.assertNotIn(MARKER, stdout)
        self.assertNotIn(MARKER, stderr)
        self.assertIn("[redacted]", stdout)
        self.assertIn("cloudflare_api", stdout)
        self.assertNotIn("custom_rules", stdout)


class CompareTests(unittest.TestCase):
    def zone(self, **overrides):
        data = example_zone(**overrides)
        return verify.parse_zone(data, 0)

    def evaluate(self, custom_rules, rate_rules, zone=None, custom_error=None, rate_error=None, missing=False):
        zone = zone or self.zone()
        if custom_error is not None:
            custom_phase = verify.Phase(error=custom_error, missing=missing)
        else:
            custom_phase = verify.Phase(rules=custom_rules)
        if rate_error is not None:
            rate_phase = verify.Phase(error=rate_error, missing=missing)
        else:
            rate_phase = verify.Phase(rules=rate_rules)
        return statuses(verify.evaluate_zone(zone, RECORDED_CUSTOM, RECORDED_RATE, custom_phase, rate_phase, []))

    def test_whitespace_and_dashboard_refs_still_match(self):
        custom = json.loads((FIXTURES / "custom_match.json").read_text(encoding="utf-8"))["result"]["rules"]
        rate = json.loads((FIXTURES / "ratelimit_match.json").read_text(encoding="utf-8"))["result"]["rules"]
        rows = self.evaluate(custom, rate)
        self.assertEqual(rows["custom_rules"]["status"], "Pass")
        self.assertEqual(rows["custom_rules"]["detail"], "3 kit rules present, in order")
        self.assertEqual(rows["actions"]["status"], "Pass")
        self.assertEqual(rows["actions"]["detail"], "kit order: block, block, managed_challenge")
        self.assertEqual(rows["rate_limit"]["status"], "Pass")
        self.assertIn("counting by ip.src", rows["rate_limit"]["detail"])
        self.assertNotIn("cf.colo.id", rows["rate_limit"]["detail"])
        self.assertEqual(rows["extra_rules"]["status"], "Pass")
        self.assertIn("Country block [block, custom]", rows["extra_rules"]["detail"])

    def test_drift_is_fail(self):
        custom = json.loads((FIXTURES / "custom_drift.json").read_text(encoding="utf-8"))["result"]["rules"]
        rate = json.loads((FIXTURES / "ratelimit_drift.json").read_text(encoding="utf-8"))["result"]["rules"]
        rows = self.evaluate(custom, rate)
        self.assertEqual(rows["custom_rules"]["status"], "Fail")
        self.assertIn("missing: kit_route_allowlist", rows["custom_rules"]["detail"])
        self.assertIn("out of order: kit_scanner_user_agents, kit_probe_paths", rows["custom_rules"]["detail"])
        self.assertEqual(rows["actions"]["status"], "Fail")
        self.assertIn("kit_probe_paths is managed_challenge, expected block", rows["actions"]["detail"])
        self.assertEqual(rows["rate_limit"]["status"], "Fail")
        self.assertIn("requests_per_period is 5, expected 100", rows["rate_limit"]["detail"])
        self.assertEqual(rows["extra_rules"]["status"], "Pass")

    def test_disabled_rule_fails(self):
        custom = json.loads((FIXTURES / "custom_match.json").read_text(encoding="utf-8"))["result"]["rules"]
        custom[0]["enabled"] = False
        rate = json.loads((FIXTURES / "ratelimit_match.json").read_text(encoding="utf-8"))["result"]["rules"]
        rows = self.evaluate(custom, rate)
        self.assertEqual(rows["custom_rules"]["status"], "Fail")
        self.assertIn("disabled: kit_probe_paths", rows["custom_rules"]["detail"])

    def test_action_override_is_the_expected_action(self):
        custom = json.loads((FIXTURES / "custom_match.json").read_text(encoding="utf-8"))["result"]["rules"]
        for rule in custom:
            if "api.example.com" in rule["expression"]:
                rule["action"] = "block"
        rate = json.loads((FIXTURES / "ratelimit_match.json").read_text(encoding="utf-8"))["result"]["rules"]
        zone = self.zone(actions={"kit_route_allowlist": "block"})
        rows = self.evaluate(custom, rate, zone=zone)
        self.assertEqual(rows["actions"]["status"], "Pass")
        self.assertIn("block, block, block", rows["actions"]["detail"])

    def test_unexpected_extra_fails_only_when_asked(self):
        custom = json.loads((FIXTURES / "custom_match.json").read_text(encoding="utf-8"))["result"]["rules"]
        rate = json.loads((FIXTURES / "ratelimit_match.json").read_text(encoding="utf-8"))["result"]["rules"]
        strict = self.zone(keep_rules=[], fail_on_extra=True)
        rows = self.evaluate(custom, rate, zone=strict)
        self.assertEqual(rows["extra_rules"]["status"], "Fail")
        self.assertIn("Country block", rows["extra_rules"]["detail"])
        loose = self.zone(keep_rules=[], fail_on_extra=False)
        rows = self.evaluate(custom, rate, zone=loose)
        self.assertEqual(rows["extra_rules"]["status"], "Pass")
        self.assertIn("extra:", rows["extra_rules"]["detail"])

    def test_missing_kept_rule_fails(self):
        custom = json.loads((FIXTURES / "custom_match.json").read_text(encoding="utf-8"))["result"]["rules"]
        rate = json.loads((FIXTURES / "ratelimit_match.json").read_text(encoding="utf-8"))["result"]["rules"]
        zone = self.zone(keep_rules=["office allow"])
        rows = self.evaluate(custom, rate, zone=zone)
        self.assertEqual(rows["extra_rules"]["status"], "Fail")
        self.assertIn("missing kept rule: office allow", rows["extra_rules"]["detail"])

    def test_empty_and_missing_phases(self):
        rows = self.evaluate([], [])
        self.assertIn("missing: kit_probe_paths", rows["custom_rules"]["detail"])
        self.assertEqual(rows["rate_limit"]["detail"], "rate limit rule is not deployed")
        error = verify.CloudflareError(404, "HTTP 404")
        rows = self.evaluate([], [], custom_error=error, rate_error=error, missing=True)
        self.assertEqual(rows["custom_rules"]["detail"], "no entrypoint ruleset for http_request_firewall_custom")
        self.assertEqual(rows["rate_limit"]["detail"], "no entrypoint ruleset for http_ratelimit")
        self.assertNotIn("cloudflare_api", rows)

    def test_auth_failure_on_both_phases_is_one_condition(self):
        error = verify.CloudflareError(403, "HTTP 403: Authentication error")
        zone = self.zone()
        custom_phase = verify.Phase(error=error, missing=False)
        rate_phase = verify.Phase(error=error, missing=False)
        rows = statuses(verify.evaluate_zone(zone, RECORDED_CUSTOM, RECORDED_RATE, custom_phase, rate_phase, []))
        self.assertEqual(list(rows), ["cloudflare_api"])
        self.assertEqual(rows["cloudflare_api"]["status"], "Fail")

    def test_rate_limit_without_ip_src_fails(self):
        custom = json.loads((FIXTURES / "custom_match.json").read_text(encoding="utf-8"))["result"]["rules"]
        rate = json.loads((FIXTURES / "ratelimit_match.json").read_text(encoding="utf-8"))["result"]["rules"]
        rate[0]["ratelimit"]["characteristics"] = ["cf.colo.id"]
        rows = self.evaluate(custom, rate)
        self.assertEqual(rows["rate_limit"]["status"], "Fail")
        self.assertIn("ip.src", rows["rate_limit"]["detail"])


class RecordedFixtureTests(unittest.TestCase):
    def fetch(self, body, status, phase):
        def transport(_url, _headers, _timeout):
            return status, body

        client = verify.CloudflareClient(MARKER, transport=transport, timeout=5)
        return verify.fetch_phase(client, ZONE_ID, phase)

    def test_recorded_match_fixture_round_trip(self):
        custom = self.fetch((FIXTURES / "custom_match.json").read_bytes(), 200, verify.PHASE_CUSTOM)
        rate = self.fetch((FIXTURES / "ratelimit_match.json").read_bytes(), 200, verify.PHASE_RATE)
        self.assertIsNone(custom.error)
        self.assertEqual(len(custom.rules), 4)
        zone = verify.parse_zone(example_zone(), 0)
        rows = statuses(verify.evaluate_zone(zone, RECORDED_CUSTOM, RECORDED_RATE, custom, rate, []))
        self.assertTrue(all(row["status"] == "Pass" for row in rows.values()))

    def test_recorded_404_means_the_phase_is_not_deployed(self):
        body = (FIXTURES / "missing_entrypoint.json").read_bytes()
        custom = self.fetch(body, 404, verify.PHASE_CUSTOM)
        rate = self.fetch(body, 404, verify.PHASE_RATE)
        self.assertTrue(custom.missing)
        self.assertTrue(rate.missing)
        zone = verify.parse_zone(example_zone(keep_rules=[]), 0)
        rows = statuses(verify.evaluate_zone(zone, RECORDED_CUSTOM, RECORDED_RATE, custom, rate, []))
        self.assertEqual(rows["custom_rules"]["status"], "Fail")
        self.assertIn("no entrypoint ruleset", rows["custom_rules"]["detail"])
        self.assertNotIn(MARKER, rows["custom_rules"]["detail"])

    def test_recorded_error_body_is_summarized_without_the_token(self):
        payload = json.loads((FIXTURES / "missing_entrypoint.json").read_text(encoding="utf-8"))
        payload["errors"][0]["message"] = "Authentication error " + MARKER
        body = json.dumps(payload).encode("utf-8")

        def transport(_url, _headers, _timeout):
            return 403, body

        zone_path = write_zones([example_zone()])
        self.addCleanup(lambda: Path(zone_path).unlink())
        code, stdout, stderr = run_main(
            ["--zones", zone_path, "--json"],
            {"CLOUDFLARE_API_TOKEN": MARKER},
            transport=transport,
        )
        self.assertEqual(code, 1)
        self.assertNotIn(MARKER, stdout)
        self.assertNotIn(MARKER, stderr)
        report = json.loads(stdout)
        self.assertFalse(report["ok"])
        self.assertEqual(report["zones"][0]["conditions"][0]["type"], "cloudflare_api")
        self.assertIn("[redacted]", report["zones"][0]["conditions"][0]["detail"])
        self.assertIn("Authentication error", report["zones"][0]["conditions"][0]["detail"])


class EndToEndTests(unittest.TestCase):
    def setUp(self):
        self.rules = load_rules()
        self.expected_custom = generate.cloudflare_rules(self.rules)
        self.expected_rate = generate.cloudflare_rate_limit(self.rules)
        self.calls = []

    def live_bodies(self, custom_rules=None, rate_rule=None):
        custom_rules = self.expected_custom if custom_rules is None else custom_rules
        rate_rule = self.expected_rate if rate_rule is None else rate_rule
        custom = [as_live(rule, index) for index, rule in enumerate(custom_rules)]
        custom.append({
            "id": "c" * 32,
            "action": "block",
            "description": "Country block",
            "enabled": True,
            "expression": '(ip.src.country in {"T1"})',
            "ref": "c" * 32,
        })
        rate = [as_live(rate_rule, 20)]
        return (
            api_body(verify.PHASE_CUSTOM, custom),
            api_body(verify.PHASE_RATE, rate),
        )

    def transport_for(self, custom_body, rate_body, probes=None):
        probes = probes or {}

        def transport(url, headers, _timeout):
            self.calls.append((url, dict(headers)))
            host = urlsplit(url).hostname
            if host == "api.cloudflare.com":
                path = url.split("/client/v4", 1)[1]
                self.assertIsNotNone(verify.ENTRYPOINT_PATH.match(path), path)
                self.assertEqual(headers.get("Authorization"), "Bearer " + MARKER)
                if path.endswith("/" + verify.PHASE_RATE + "/entrypoint"):
                    return 200, rate_body
                if path.endswith("/" + verify.PHASE_CUSTOM + "/entrypoint"):
                    return 200, custom_body
                raise AssertionError(path)
            self.assertNotIn("Authorization", headers)
            user_agent = headers.get("User-Agent", "")
            if "sqlmap" in user_agent:
                return probes.get("scanner", (403, None))[0], b""
            if url.endswith("/.env"):
                return probes.get("path", (403, None))[0], b""
            return probes.get("root", (200, None))[0], b""

        return transport

    def test_matching_zone_passes(self):
        custom_body, rate_body = self.live_bodies()
        zone_path = write_zones([example_zone()])
        self.addCleanup(lambda: Path(zone_path).unlink())
        code, stdout, stderr = run_main(
            ["--zones", zone_path],
            {"CLOUDFLARE_API_TOKEN": MARKER},
            transport=self.transport_for(custom_body, rate_body),
        )
        self.assertEqual(stderr, "")
        self.assertEqual(code, 0, stdout)
        self.assertIn("Conditions", stdout)
        self.assertIn("TYPE", stdout)
        self.assertIn("STATUS", stdout)
        self.assertIn("DETAIL", stdout)
        self.assertIn("5 kit rules present, in order", stdout)
        self.assertIn("kit order: block, block, block, managed_challenge, managed_challenge", stdout)
        self.assertIn("100 requests per 10 seconds, block for 10 seconds, counting by cf.colo.id, ip.src", stdout)
        self.assertIn("kept: Country block [block, custom]", stdout)
        self.assertIn("ok: 1 zone", stdout)
        self.assertNotIn(MARKER, stdout)
        hosts = [urlsplit(url).hostname for url, _headers in self.calls]
        self.assertEqual(hosts, ["api.cloudflare.com", "api.cloudflare.com"])

    def test_json_output_and_a_second_run_match(self):
        custom_body, rate_body = self.live_bodies()
        zone_path = write_zones([example_zone()])
        self.addCleanup(lambda: Path(zone_path).unlink())
        args = ["--zones", zone_path, "--json"]
        env = {"CLOUDFLARE_API_TOKEN": MARKER}
        first = run_main(args, env, transport=self.transport_for(custom_body, rate_body))
        second = run_main(args, env, transport=self.transport_for(custom_body, rate_body))
        self.assertEqual(first[0], 0)
        self.assertEqual(first[1], second[1])
        report = json.loads(first[1])
        self.assertTrue(report["ok"])
        self.assertEqual(report["kit_version"], self.rules["kit_version"])
        self.assertEqual(report["summary"], {"zones": 1, "failed_zones": 0, "failed_conditions": 0})
        self.assertEqual(
            [row["type"] for row in report["zones"][0]["conditions"]],
            ["custom_rules", "actions", "rate_limit", "extra_rules"],
        )

    def test_missing_rule_and_rate_limit_drift_fail(self):
        custom = list(self.expected_custom[:-1])
        rate = dict(self.expected_rate)
        rate["ratelimit"] = dict(rate["ratelimit"])
        rate["ratelimit"]["requests_per_period"] = 1
        custom_body, rate_body = self.live_bodies(custom, rate)
        zone_path = write_zones([example_zone()])
        self.addCleanup(lambda: Path(zone_path).unlink())
        code, stdout, stderr = run_main(
            ["--zones", zone_path],
            {"CLOUDFLARE_API_TOKEN": MARKER},
            transport=self.transport_for(custom_body, rate_body),
        )
        self.assertEqual(code, 1)
        self.assertEqual(stderr, "")
        self.assertIn("missing: kit_private_host_gate", stdout)
        self.assertIn("requests_per_period is 1, expected 100", stdout)
        self.assertIn("failed: 1 of 1 zone, 2 conditions", stdout)

    def test_description_cannot_carry_the_token_into_the_report(self):
        custom_body, rate_body = self.live_bodies()
        payload = json.loads(custom_body.decode("utf-8"))
        payload["result"]["rules"][-1]["description"] = MARKER
        custom_body = json.dumps(payload).encode("utf-8")
        zone_path = write_zones([example_zone(keep_rules=[])])
        self.addCleanup(lambda: Path(zone_path).unlink())
        code, stdout, stderr = run_main(
            ["--zones", zone_path, "--json"],
            {"CLOUDFLARE_API_TOKEN": MARKER},
            transport=self.transport_for(custom_body, rate_body),
        )
        self.assertEqual(code, 0, stdout)
        self.assertNotIn(MARKER, stdout)
        self.assertNotIn(MARKER, stderr)
        self.assertIn("[redacted]", stdout)

    def test_probes_are_opt_in_and_do_not_send_the_token(self):
        custom_body, rate_body = self.live_bodies()
        zone_path = write_zones([example_zone()])
        self.addCleanup(lambda: Path(zone_path).unlink())
        refused = []

        def connect(address, timeout):
            refused.append((address, timeout))
            raise ConnectionRefusedError("nope")

        code, stdout, stderr = run_main(
            ["--zones", zone_path, "--probe"],
            {"CLOUDFLARE_API_TOKEN": MARKER},
            transport=self.transport_for(custom_body, rate_body),
            connect=connect,
        )
        self.assertEqual(code, 0, stdout)
        self.assertEqual(stderr, "")
        self.assertIn("GET https://example.com/ returned 200", stdout)
        self.assertIn("GET https://example.com/.env returned 403", stdout)
        self.assertIn("GET https://example.com/ with scanner User-Agent returned 403", stdout)
        self.assertIn("203.0.113.10:443 did not accept a TCP connection (connection refused)", stdout)
        probe_calls = [(url, headers) for url, headers in self.calls if "api.cloudflare.com" not in url]
        self.assertEqual(
            [(url, headers["User-Agent"]) for url, headers in probe_calls],
            [
                ("https://example.com/", verify.USER_AGENT),
                ("https://example.com/.env", verify.USER_AGENT),
                ("https://example.com/", "sqlmap/1.9"),
            ],
        )
        for _url, headers in probe_calls:
            self.assertNotIn("Authorization", headers)
            self.assertNotIn(MARKER, headers["User-Agent"])
        self.assertEqual(refused, [(("203.0.113.10", 443), 20)])

    def test_probe_miss_and_open_origin_fail(self):
        custom_body, rate_body = self.live_bodies()
        zone_path = write_zones([example_zone()])
        self.addCleanup(lambda: Path(zone_path).unlink())

        class OpenPort(object):
            def close(self):
                return None

        code, stdout, _stderr = run_main(
            ["--zones", zone_path, "--probe", "--json"],
            {"CLOUDFLARE_API_TOKEN": MARKER},
            transport=self.transport_for(custom_body, rate_body, probes={"path": (200, None)}),
            connect=lambda _address, _timeout: OpenPort(),
        )
        self.assertEqual(code, 1)
        report = json.loads(stdout)
        rows = statuses(report["zones"][0]["conditions"])
        self.assertEqual(rows["probe_path"]["status"], "Fail")
        self.assertIn("expected 403 or 444", rows["probe_path"]["detail"])
        self.assertEqual(rows["probe_origin"]["status"], "Fail")
        self.assertIn("accepted a TCP connection", rows["probe_origin"]["detail"])
        self.assertEqual(rows["probe_root"]["status"], "Pass")
        self.assertEqual(rows["probe_scanner_ua"]["status"], "Pass")

    def test_closed_connection_counts_as_blocked(self):
        custom_body, rate_body = self.live_bodies()

        def transport(url, headers, timeout):
            if url.endswith("/.env"):
                raise ConnectionResetError("reset")
            return self.transport_for(custom_body, rate_body)(url, headers, timeout)

        zone_path = write_zones([{
            "name": "example.com",
            "id": ZONE_ID,
            "probe_url": "https://example.com",
            "keep_rules": ["country block"],
        }])
        self.addCleanup(lambda: Path(zone_path).unlink())
        code, stdout, _stderr = run_main(
            ["--zones", zone_path, "--probe"],
            {"CLOUDFLARE_API_TOKEN": MARKER},
            transport=transport,
        )
        self.assertEqual(code, 0, stdout)
        self.assertIn("https://example.com/.env closed the connection", stdout)

    def test_skip_probes_and_missing_probe_url(self):
        custom_body, rate_body = self.live_bodies()
        skipped = write_zones([example_zone(skip_probes=True)])
        self.addCleanup(lambda: Path(skipped).unlink())
        code, stdout, _stderr = run_main(
            ["--zones", skipped, "--probe"],
            {"CLOUDFLARE_API_TOKEN": MARKER},
            transport=self.transport_for(custom_body, rate_body),
        )
        self.assertEqual(code, 0, stdout)
        self.assertNotIn("probe_root", stdout)
        bare = write_zones([{"name": "example.com", "id": ZONE_ID, "keep_rules": ["country block"]}])
        self.addCleanup(lambda: Path(bare).unlink())
        self.calls = []
        code, stdout, _stderr = run_main(
            ["--zones", bare, "--probe"],
            {"CLOUDFLARE_API_TOKEN": MARKER},
            transport=self.transport_for(custom_body, rate_body),
        )
        self.assertEqual(code, 1)
        self.assertIn("probe_url is not set", stdout)
        self.assertTrue(all("api.cloudflare.com" in url for url, _headers in self.calls))

    def test_two_zones_report_a_partial_failure(self):
        custom_body, rate_body = self.live_bodies()
        missing = (FIXTURES / "missing_entrypoint.json").read_bytes()
        other = "b" * 32

        def transport(url, headers, timeout):
            if other in url:
                return 404, missing
            return self.transport_for(custom_body, rate_body)(url, headers, timeout)

        zone_path = write_zones([
            example_zone(),
            {"name": "other.example.com", "id": other, "keep_rules": []},
        ])
        self.addCleanup(lambda: Path(zone_path).unlink())
        code, stdout, _stderr = run_main(
            ["--zones", zone_path, "--json"],
            {"CLOUDFLARE_API_TOKEN": MARKER},
            transport=transport,
        )
        self.assertEqual(code, 1)
        report = json.loads(stdout)
        self.assertFalse(report["ok"])
        self.assertEqual(report["summary"]["zones"], 2)
        self.assertEqual(report["summary"]["failed_zones"], 1)
        self.assertTrue(report["zones"][0]["ok"])
        self.assertFalse(report["zones"][1]["ok"])


class ConfigTests(unittest.TestCase):
    def test_example_zones_file_loads(self):
        zones = verify.load_zones(str(ROOT / "rules" / "zones.example.json"))
        self.assertEqual(len(zones), 1)
        self.assertEqual(zones[0]["name"], "example.com")
        self.assertEqual(zones[0]["id"], "0" * 32)
        self.assertEqual(zones[0]["probe_url"], "https://example.com/")
        self.assertEqual(zones[0]["origin"], ("203.0.113.10", 443))
        self.assertEqual(zones[0]["keep_rules"], ["country block"])
        self.assertFalse(zones[0]["fail_on_extra"])
        rules = load_rules()
        verify.check_action_refs(zones, generate.cloudflare_rules(rules), generate.cloudflare_rate_limit(rules))

    def test_help_does_not_need_a_token(self):
        code, stdout, _stderr = run_main(["--help"], {})
        self.assertEqual(code, 0)
        self.assertIn("--zones", stdout)
        self.assertIn("--probe", stdout)
        self.assertIn("--json", stdout)

    def test_missing_token_exits_2(self):
        zone_path = write_zones([example_zone()])
        self.addCleanup(lambda: Path(zone_path).unlink())
        code, _stdout, stderr = run_main(["--zones", zone_path], {})
        self.assertEqual(code, 2)
        self.assertIn("CLOUDFLARE_API_TOKEN", stderr)
        self.assertNotIn(MARKER, stderr)

    def test_bad_config_exits_2(self):
        cases = [
            ([{"name": "example.com", "id": "not-a-zone"}], "32 character hex"),
            ([{"name": "example.com", "id": ZONE_ID, "unexpected": True}], "unknown field"),
            ([{"name": "example.com", "id": ZONE_ID}, {"name": "other.example.com", "id": ZONE_ID}], "duplicate zone id"),
            ([{"name": "example.com", "id": ZONE_ID, "probe_url": "https://user:secret@example.com"}], "credentials"),
            ([{"name": "example.com", "id": ZONE_ID, "origin": "https://203.0.113.10:443"}], "host:port"),
            ([{"name": "example.com", "id": ZONE_ID, "actions": {"kit_not_a_rule": "block"}}], "unknown rule ref"),
        ]
        for zones, needle in cases:
            path = write_zones(zones)
            self.addCleanup(lambda path=path: Path(path).unlink())
            code, _stdout, stderr = run_main(["--zones", path], {})
            self.assertEqual(code, 2, stderr)
            self.assertIn(needle, stderr)

    def test_invalid_json_and_timeout(self):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        handle.write("{")
        handle.close()
        self.addCleanup(lambda: Path(handle.name).unlink())
        code, _stdout, stderr = run_main(["--zones", handle.name], {})
        self.assertEqual(code, 2)
        self.assertIn("not valid JSON", stderr)
        code, _stdout, stderr = run_main(["--zones", handle.name, "--timeout", "0"], {})
        self.assertEqual(code, 2)
        self.assertIn("timeout", stderr)

    def test_probe_judgements(self):
        ok, detail = verify.judge_blocked("https://example.com/.env", 444, None, False)
        self.assertTrue(ok)
        self.assertIn("444", detail)
        ok, detail = verify.judge_blocked("https://example.com/", 403, None, True)
        self.assertTrue(ok)
        self.assertIn("scanner User-Agent", detail)
        ok, _detail = verify.judge_blocked("https://example.com/.env", None, ConnectionResetError("reset"), False)
        self.assertTrue(ok)
        ok, detail = verify.judge_root("https://example.com/", 200, None)
        self.assertTrue(ok)
        ok, detail = verify.judge_root("https://example.com/", 301, None)
        self.assertFalse(ok)
        self.assertIn("301", detail)
        ok, detail = verify.judge_blocked("https://example.com/.env", None, verify.socket.timeout("timed out"), False)
        self.assertFalse(ok)
        self.assertIn("timed out", detail)


if __name__ == "__main__":
    unittest.main()
