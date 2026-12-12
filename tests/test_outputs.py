import json
import re
import unittest
import uuid

from helpers import ROOT, cf_eval, load_module, load_rules, nginx_lookup, parse_nginx_maps, tokenize, FIELDS, KEYWORDS, FUNCTIONS

generate = load_module("kit_generate_outputs", "scripts/generate.py")

CHROME = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36"
GENERATED = ROOT / "generated"


def cloudflare_document():
    return json.loads((GENERATED / "cloudflare" / "custom-rules.json").read_text())


class CloudflareOutputTests(unittest.TestCase):
    def setUp(self):
        self.document = cloudflare_document()
        self.custom = self.document["custom_rules"]["rules"]
        self.rate = self.document["rate_limit_rules"]["rules"]

    def test_free_plan_limits(self):
        self.assertEqual(len(self.custom), 5)
        self.assertEqual(len(self.rate), 1)
        self.assertEqual(self.document["custom_rules"]["phase"], "http_request_firewall_custom")
        self.assertEqual(self.document["rate_limit_rules"]["phase"], "http_ratelimit")

    def test_rule_shape(self):
        refs = [rule["ref"] for rule in self.custom + self.rate]
        self.assertEqual(len(refs), len(set(refs)))
        for rule in self.custom + self.rate:
            self.assertIn(rule["action"], {"block", "managed_challenge"})
            self.assertTrue(rule["enabled"])
            self.assertTrue(rule["description"])

    def test_expressions_fit_the_length_limit(self):
        for rule in self.custom + self.rate:
            self.assertLess(len(rule["expression"]), 4096, rule["ref"])

    def test_expressions_use_only_free_plan_syntax(self):
        for rule in self.custom + self.rate:
            for kind, text in tokenize(rule["expression"]):
                if kind == "word":
                    self.assertTrue(text in KEYWORDS or text in FUNCTIONS or text in FIELDS, "%s: %s" % (rule["ref"], text))
            self.assertNotIn("matches", rule["expression"])
            self.assertNotIn("~", rule["expression"])

    def test_every_expression_parses_and_evaluates(self):
        for rule in self.custom + self.rate:
            cf_eval(rule["expression"])

    def test_rate_limit_matches_free_plan(self):
        limit = self.rate[0]["ratelimit"]
        self.assertEqual(limit["period"], 10)
        self.assertEqual(limit["requests_per_period"], 100)
        self.assertEqual(limit["mitigation_timeout"], 10)
        self.assertIn("ip.src", limit["characteristics"])

    def test_probe_rule_behaviour(self):
        rule = self.custom[0]["expression"]
        for path in ["/.env", "/.ENV", "/.git/HEAD", "/.svn/entries", "/wp-admin/admin.php", "/wp-login.php", "/phpmyadmin/", "/actuator/health", "/vendor/phpunit/x.php", "/a/../b"]:
            self.assertTrue(cf_eval(rule, path=path), path)
        self.assertTrue(cf_eval(rule, path="/x", query="f=%2e%2e/etc/passwd"))
        self.assertTrue(cf_eval(rule, path="/x", query="f=a%00"))
        for path in ["/", "/index.html", "/blog/post-1", "/.well-known/security.txt", "/assets/app.js", "/config.json.bak"]:
            self.assertFalse(cf_eval(rule, path=path), path)

    def test_scanner_user_agent_rule_behaviour(self):
        rule = self.custom[1]["expression"]
        for agent in ["sqlmap/1.9.9#stable (https://sqlmap.org)", "Fuzz Faster U Fool v2.1.0", "Nuclei - Open-source project", "Mozilla/5.0 (spa-api-recon)", "ARTEX-Assessment/1.0", "gobuster/3.6", "Mozilla/5.00 (Nikto/2.5.0)"]:
            self.assertTrue(cf_eval(rule, ua=agent), agent)
        for agent in [CHROME, "curl/8.5.0", "python-requests/2.32.3", "Go-http-client/2.0", "Stripe/1.0", "", "UptimeRobot/2.0"]:
            self.assertFalse(cf_eval(rule, ua=agent), agent)

    def test_schema_rule_behaviour(self):
        rule = self.custom[2]["expression"]
        for path in ["/openapi.json", "/docs", "/swagger.json", "/graphql", "/metrics", "/DOCS"]:
            self.assertTrue(cf_eval(rule, host="api.example.com", path=path), path)
        self.assertTrue(cf_eval(rule, host="api.example.com", path="/health", method="PUT"))
        self.assertTrue(cf_eval(rule, host="api.example.com", path="/health", method="TRACE"))
        self.assertFalse(cf_eval(rule, host="api.example.com", path="/health", method="POST"))
        self.assertFalse(cf_eval(rule, host="api.example.com", path="/health", method="GET"))
        self.assertFalse(cf_eval(rule, host="www.example.com", path="/docs"))

    def test_route_allowlist_behaviour(self):
        rule = self.custom[3]["expression"]
        for path in ["/", "/health", "/order/abc", "/download/file.zip", "/static/app.css", "/webhook"]:
            self.assertFalse(cf_eval(rule, host="api.example.com", path=path), path)
        for path in ["/admin", "/api/v1/users", "/secret", "/Health"]:
            self.assertTrue(cf_eval(rule, host="api.example.com", path=path), path)
        self.assertFalse(cf_eval(rule, host="www.example.com", path="/admin"))

    def test_private_host_gate_behaviour(self):
        rule = self.custom[4]["expression"]
        self.assertTrue(cf_eval(rule, host="private.example.com"))
        self.assertFalse(cf_eval(rule, host="www.example.com"))

    def test_rate_limit_scope(self):
        rule = self.rate[0]["expression"]
        for host in ["example.com", "www.example.com", "api.example.com", "private.example.com"]:
            self.assertTrue(cf_eval(rule, host=host), host)
        self.assertFalse(cf_eval(rule, host="other.test"))

    def test_markdown_contains_every_expression_and_the_access_recipe(self):
        text = (GENERATED / "cloudflare" / "waf-expressions.md").read_text()
        for rule in self.custom + self.rate:
            self.assertIn(rule["expression"], text, rule["ref"])
        self.assertIn("Cloudflare Access recipe", text)
        self.assertIn("One-time PIN", text)
        self.assertEqual(text.count("\x60\x60\x60") % 2, 0)


class NginxOutputTests(unittest.TestCase):
    def setUp(self):
        self.main = (GENERATED / "nginx" / "agentic-scanner-defense.conf").read_text()
        self.server = (GENERATED / "nginx" / "agentic-scanner-defense-server.conf").read_text()
        self.maps = parse_nginx_maps(self.main)

    def statements(self, text):
        for number, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            yield number, stripped

    def test_braces_are_balanced(self):
        self.assertEqual(self.main.count("{"), self.main.count("}"))
        self.assertEqual(self.server.count("{"), self.server.count("}"))

    def test_every_line_is_a_valid_shape(self):
        for text in (self.main, self.server):
            in_log_format = False
            for number, line in self.statements(text):
                if line.startswith("log_format"):
                    in_log_format = True
                if in_log_format:
                    if line.endswith(";"):
                        in_log_format = False
                    continue
                ok = line.endswith(";") or line.endswith("{") or line == "}" or line.endswith("}")
                self.assertTrue(ok, "line %d: %s" % (number, line))

    def test_real_ip_block(self):
        self.assertIn("real_ip_header CF-Connecting-IP;", self.main)
        self.assertIn("set_real_ip_from 127.0.0.1;", self.main)
        self.assertIn("set_real_ip_from ::1;", self.main)
        self.assertEqual(self.main.count("set_real_ip_from"), len(load_rules()["real_ip"]["cloudflare_ranges"]) + 2 + self.main.count("# set_real_ip_from"))

    def test_rate_limit_directives(self):
        self.assertIn("limit_req_zone $binary_remote_addr zone=kit_per_ip:10m rate=10r/s;", self.main)
        self.assertIn("limit_req zone=kit_per_ip burst=100 nodelay;", self.server)
        self.assertIn("limit_req_status 429;", self.main)

    def test_server_file_blocks_with_444(self):
        self.assertIn("if ($kit_scanner_ua) { return 444; }", self.server)
        self.assertIn("if ($kit_probe_any) { return 444; }", self.server)

    def probe_value(self, path, request_uri=None):
        probe = nginx_lookup(self.maps, "kit_probe_path", path)
        traversal = nginx_lookup(self.maps, "kit_traversal", request_uri or path)
        return nginx_lookup(self.maps, "kit_probe_any", probe + traversal)

    def test_probe_maps_agree_with_cloudflare_rule(self):
        rule = cloudflare_document()["custom_rules"]["rules"][0]["expression"]
        samples = ["/.env", "/.ENV", "/.git/HEAD", "/.svn/entries", "/wp-admin/admin.php", "/wp-login.php", "/phpmyadmin/", "/actuator/health",
                   "/vendor/phpunit/x.php", "/a/../b", "/", "/index.html", "/blog/post-1", "/.well-known/security.txt", "/assets/app.js",
                   "/config.json", "/config.json.bak", "/backup.sql", "/server-status", "/cgi-bin/test.sh"]
        for path in samples:
            expected = "1" if cf_eval(rule, path=path) else "0"
            self.assertEqual(self.probe_value(path), expected, path)

    def test_encoded_traversal(self):
        self.assertEqual(self.probe_value("/x", "/x?f=%2e%2e/etc/passwd"), "1")
        self.assertEqual(self.probe_value("/x", "/x?f=a%00"), "1")
        self.assertEqual(self.probe_value("/x", "/x?page=2"), "0")

    def test_scanner_user_agent_map(self):
        rule = cloudflare_document()["custom_rules"]["rules"][1]["expression"]
        agents = ["sqlmap/1.9.9", "Fuzz Faster U Fool v2.1.0", "Nuclei - Open-source project", "Mozilla/5.0 (spa-api-recon)", "ARTEX-Assessment/1.0",
                  CHROME, "curl/8.5.0", "python-requests/2.32.3", "", "Googlebot/2.1"]
        for agent in agents:
            expected = "1" if cf_eval(rule, ua=agent) else "0"
            self.assertEqual(nginx_lookup(self.maps, "kit_scanner_ua", agent), expected, agent)

    def test_api_deny_map(self):
        def deny(path, method):
            schema = nginx_lookup(self.maps, "kit_schema_path", path)
            bad = nginx_lookup(self.maps, "kit_bad_method", method)
            return nginx_lookup(self.maps, "kit_api_deny", schema + bad)
        self.assertEqual(deny("/openapi.json", "GET"), "1")
        self.assertEqual(deny("/health", "PUT"), "1")
        self.assertEqual(deny("/health", "GET"), "0")
        self.assertEqual(deny("/order/1", "POST"), "0")

    def test_regexes_compile(self):
        for name, (_source, entries) in self.maps.items():
            for key, _value in entries:
                if key.startswith("~"):
                    re.compile(key.lstrip("~*"))


class CaddyOutputTests(unittest.TestCase):
    def setUp(self):
        self.text = (GENERATED / "caddy" / "agentic-scanner-defense.caddy").read_text()
        self.lines = [l.strip() for l in self.text.splitlines() if l.strip() and not l.strip().startswith("#")]

    def test_snippets_are_defined_and_balanced(self):
        self.assertIn("(agentic_scanner_defense) {", self.lines)
        self.assertIn("(agentic_scanner_defense_api) {", self.lines)
        self.assertEqual(self.text.count("{") - sum(l.count("{") for l in self.text.splitlines() if l.strip().startswith("#")),
                         self.text.count("}") - sum(l.count("}") for l in self.text.splitlines() if l.strip().startswith("#")))

    def test_every_respond_uses_a_defined_matcher(self):
        defined = set(l.split()[0] for l in self.lines if l.startswith("@"))
        used = set(l.split()[1] for l in self.lines if l.startswith("respond"))
        self.assertTrue(used)
        self.assertTrue(used <= defined, used - defined)

    def test_user_agent_regex_is_valid_and_behaves(self):
        line = [l for l in self.lines if l.startswith("@kit_scanner_ua")][0]
        pattern = line.split('"')[1]
        self.assertTrue(pattern.startswith("(?i)"))
        regex = re.compile(pattern)
        self.assertTrue(regex.search("sqlmap/1.9.9"))
        self.assertTrue(regex.search("Fuzz Faster U Fool v2"))
        self.assertFalse(regex.search(CHROME))

    def test_response_codes(self):
        self.assertIn("respond @kit_probe_exact 403", self.lines)
        self.assertIn("respond @kit_bad_method 405", self.lines)

    def test_notes_about_rate_limit_plugin_and_real_ip(self):
        self.assertIn("caddy-ratelimit", self.text)
        self.assertIn("client_ip_headers CF-Connecting-IP", self.text)


class SigmaOutputTests(unittest.TestCase):
    def setUp(self):
        self.files = sorted((GENERATED / "sigma").glob("*.yml"))
        self.documents = {}
        for path in self.files:
            self.documents[path.name] = path.read_text().split("---\n")

    def test_expected_rules_exist(self):
        names = set(p.name for p in self.files)
        for required in ["web_probe_paths.yml", "web_scanner_useragents.yml", "web_404_burst.yml", "web_canary_paths.yml", "web_schema_probe.yml"]:
            self.assertIn(required, names)
        self.assertTrue(any(n.startswith("web_wordlist_walk_") for n in names))

    def test_text_shape(self):
        for path in self.files:
            text = path.read_text()
            self.assertNotIn("\t", text, path.name)
            self.assertTrue(text.endswith("\n"), path.name)
            for document in self.documents[path.name]:
                for key in ("title:", "id:", "status:", "description:", "logsource:" if "correlation:" not in document else "correlation:"):
                    self.assertIn(key, document, "%s lacks %s" % (path.name, key))

    def test_ids_are_unique_uuids(self):
        seen = []
        for path in self.files:
            for document in self.documents[path.name]:
                match = re.search(r"^id: (\S+)$", document, re.M)
                self.assertIsNotNone(match, path.name)
                uuid.UUID(match.group(1))
                seen.append(match.group(1))
        self.assertEqual(len(seen), len(set(seen)))

    def test_correlations_reference_existing_rules(self):
        for path in self.files:
            names = set(re.findall(r"^name: (\S+)$", path.read_text(), re.M))
            for document in self.documents[path.name]:
                if "correlation:" not in document:
                    continue
                referenced = re.findall(r"^        - '?(kit_\w+)'?$", document, re.M)
                self.assertTrue(referenced, path.name)
                self.assertTrue(set(referenced) <= names, "%s references unknown rules" % path.name)

    def test_correlation_thresholds_follow_rules(self):
        rules = load_rules()
        burst = self.documents["web_404_burst.yml"][1]
        self.assertIn("gte: %d" % rules["thresholds"]["not_found_burst"]["count"], burst)
        self.assertIn("timespan: 1m", burst)
        walk = self.documents["web_wordlist_walk_ffuf_common_head.yml"][-1]
        self.assertIn("type: temporal_ordered", walk)
        steps = re.findall(r"^        - '?(kit_\w+)'?$", walk, re.M)
        self.assertEqual(len(steps), rules["wordlist_walks"][0]["min_ordered_hits"])

    def test_parses_as_yaml_when_pyyaml_is_available(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed (optional)")
        for path in self.files:
            documents = list(yaml.safe_load_all(path.read_text()))
            self.assertEqual(len(documents), len(self.documents[path.name]), path.name)
            for document in documents:
                self.assertIsInstance(document, dict)
                self.assertIn("title", document)
                if "correlation" in document:
                    self.assertIn(document["correlation"]["type"], {"event_count", "temporal_ordered"})
                else:
                    self.assertIn("detection", document)
                    self.assertIn("condition", document["detection"])
                    self.assertEqual(document["logsource"]["category"], "webserver")
        probe = yaml.safe_load((GENERATED / "sigma" / "web_probe_paths.yml").read_text())
        self.assertIn("/.env", probe["detection"]["selection_exact"]["cs-uri-stem"])
        self.assertIn("/.git", probe["detection"]["selection_prefix"]["cs-uri-stem|startswith"])
        ua = yaml.safe_load((GENERATED / "sigma" / "web_scanner_useragents.yml").read_text())
        self.assertIn("sqlmap", ua["detection"]["selection"]["c-useragent|contains"])


if __name__ == "__main__":
    unittest.main()
