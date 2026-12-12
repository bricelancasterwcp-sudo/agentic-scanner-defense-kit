import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from helpers import ROOT, RULES_PATH, load_module, load_rules

generate = load_module("kit_generate", "scripts/generate.py")
SCRIPT = str(ROOT / "scripts" / "generate.py")


def run_script(*args):
    return subprocess.run([sys.executable, SCRIPT] + list(args), capture_output=True, text=True)


class GeneratorDeterminismTests(unittest.TestCase):
    def test_generate_all_is_repeatable(self):
        rules = load_rules()
        self.assertEqual(generate.generate_all(rules), generate.generate_all(load_rules()))

    def test_two_runs_write_identical_bytes(self):
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            self.assertEqual(run_script("--out", first).returncode, 0)
            self.assertEqual(run_script("--out", second).returncode, 0)
            files_a = sorted(p.relative_to(first) for p in Path(first).rglob("*") if p.is_file())
            files_b = sorted(p.relative_to(second) for p in Path(second).rglob("*") if p.is_file())
            self.assertEqual(files_a, files_b)
            for relative in files_a:
                self.assertEqual((Path(first) / relative).read_bytes(), (Path(second) / relative).read_bytes(), str(relative))

    def test_expected_outputs_exist(self):
        outputs = generate.generate_all(load_rules())
        for required in [
            "cloudflare/custom-rules.json",
            "cloudflare/waf-expressions.md",
            "nginx/agentic-scanner-defense.conf",
            "caddy/agentic-scanner-defense.caddy",
        ]:
            self.assertIn(required, outputs)
        self.assertTrue(any(name.startswith("sigma/") for name in outputs))

    def test_committed_generated_files_match_rules(self):
        problems = generate.check_outputs(generate.generate_all(load_rules()), ROOT / "generated")
        self.assertEqual(problems, [])

    def test_outputs_have_no_timestamps_or_absolute_paths(self):
        for name, text in generate.generate_all(load_rules()).items():
            self.assertNotIn("/workspace", text, name)
            self.assertNotIn("/home/", text, name)


class CheckModeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name)
        self.assertEqual(run_script("--out", str(self.out)).returncode, 0)

    def tearDown(self):
        self.tmp.cleanup()

    def test_check_passes_on_fresh_output(self):
        result = run_script("--check", "--out", str(self.out))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("ok", result.stdout)

    def test_check_does_not_write(self):
        target = self.out / "nginx" / "agentic-scanner-defense.conf"
        target.write_text("tampered\n")
        run_script("--check", "--out", str(self.out))
        self.assertEqual(target.read_text(), "tampered\n")

    def test_check_detects_modified_file(self):
        (self.out / "nginx" / "agentic-scanner-defense.conf").write_text("tampered\n")
        result = run_script("--check", "--out", str(self.out))
        self.assertEqual(result.returncode, 1)
        self.assertIn("differs: nginx/agentic-scanner-defense.conf", result.stdout)

    def test_check_detects_missing_file(self):
        (self.out / "caddy" / "agentic-scanner-defense.caddy").unlink()
        result = run_script("--check", "--out", str(self.out))
        self.assertEqual(result.returncode, 1)
        self.assertIn("missing: caddy/agentic-scanner-defense.caddy", result.stdout)

    def test_check_detects_unexpected_file(self):
        (self.out / "sigma" / "stale.yml").write_text("title: stale\n")
        result = run_script("--check", "--out", str(self.out))
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected: sigma/stale.yml", result.stdout)

    def test_check_detects_rules_drift(self):
        rules = load_rules()
        rules["probe_paths"]["exact"].append("/drift-check.txt")
        rules_file = self.out.parent / (self.out.name + "-rules.json")
        rules_file.write_text(json.dumps(rules))
        try:
            result = run_script("--check", "--rules", str(rules_file), "--out", str(self.out))
            self.assertEqual(result.returncode, 1)
        finally:
            rules_file.unlink()

    def test_write_removes_stale_files(self):
        stale = self.out / "sigma" / "stale.yml"
        stale.write_text("title: stale\n")
        self.assertEqual(run_script("--out", str(self.out)).returncode, 0)
        self.assertFalse(stale.exists())


class RulesValidationTests(unittest.TestCase):
    def write_rules(self, rules):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump(rules, handle)
        handle.close()
        self.addCleanup(lambda: Path(handle.name).unlink())
        return handle.name

    def test_missing_list_is_rejected(self):
        rules = load_rules()
        del rules["scanner_user_agents"]
        with tempfile.TemporaryDirectory() as out:
            result = run_script("--rules", self.write_rules(rules), "--out", out)
        self.assertEqual(result.returncode, 2)
        self.assertIn("scanner_user_agents", result.stderr)

    def test_path_without_slash_is_rejected(self):
        rules = load_rules()
        rules["probe_paths"]["exact"].append("no-slash")
        with self.assertRaises(generate.RulesError):
            generate.validate_rules(rules)

    def test_walk_shorter_than_minimum_is_rejected(self):
        rules = load_rules()
        rules["wordlist_walks"][0]["min_ordered_hits"] = 999
        with self.assertRaises(generate.RulesError):
            generate.validate_rules(rules)

    def test_not_json_is_rejected(self):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        handle.write("{ nope")
        handle.close()
        self.addCleanup(lambda: Path(handle.name).unlink())
        with tempfile.TemporaryDirectory() as out:
            self.assertEqual(run_script("--rules", handle.name, "--out", out).returncode, 2)

    def test_missing_rules_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as out:
            self.assertEqual(run_script("--rules", "/nonexistent/rules.json", "--out", out).returncode, 2)

    def test_default_rules_file_is_valid(self):
        generate.load_rules(RULES_PATH)


class SingleSourceOfTruthTests(unittest.TestCase):
    def test_every_rules_value_reaches_every_format(self):
        rules = load_rules()
        outputs = generate.generate_all(rules)
        cloudflare = outputs["cloudflare/custom-rules.json"]
        nginx = outputs["nginx/agentic-scanner-defense.conf"]
        caddy = outputs["caddy/agentic-scanner-defense.caddy"]
        sigma = "\n".join(text for name, text in outputs.items() if name.startswith("sigma/"))
        for path in rules["probe_paths"]["exact"] + rules["probe_paths"]["prefixes"]:
            self.assertIn(json.dumps(path)[1:-1], cloudflare, path)
            self.assertIn(generate.rx(path), nginx, path)
            self.assertIn(path, caddy, path)
            self.assertTrue(path in sigma, path)
        for agent in rules["scanner_user_agents"]:
            self.assertIn(agent, cloudflare, agent)
            self.assertIn(generate.rx(agent), nginx, agent)
            self.assertIn(generate.rx(agent), caddy, agent)
            self.assertTrue(agent in sigma, agent)
        for path in rules["schema_debug_paths"]:
            for text in (cloudflare, caddy, sigma):
                self.assertTrue(path in text, path)
            self.assertIn(generate.rx(path), nginx, path)
        for path in rules["canary_paths"]:
            self.assertTrue(path in sigma, path)

    def test_a_new_rule_appears_everywhere_after_regeneration(self):
        rules = load_rules()
        rules["probe_paths"]["exact"].append("/my-new-probe.txt")
        rules["scanner_user_agents"].append("my-new-scanner")
        outputs = generate.generate_all(rules)
        self.assertIn("/my-new-probe.txt", outputs["cloudflare/custom-rules.json"])
        self.assertIn("my-new-scanner", outputs["cloudflare/custom-rules.json"])
        self.assertIn("my-new-probe", outputs["nginx/agentic-scanner-defense.conf"])
        self.assertIn("my-new-scanner", outputs["caddy/agentic-scanner-defense.caddy"])
        self.assertIn("my-new-scanner", outputs["sigma/web_scanner_useragents.yml"])
        self.assertIn("/my-new-probe.txt", outputs["sigma/web_probe_paths.yml"])

    def test_rate_limit_numbers_follow_rules(self):
        rules = load_rules()
        rules["rate_limit"] = {"requests": 50, "period_seconds": 10, "mitigation_seconds": 10}
        outputs = generate.generate_all(rules)
        document = json.loads(outputs["cloudflare/custom-rules.json"])
        limit = document["rate_limit_rules"]["rules"][0]["ratelimit"]
        self.assertEqual((limit["requests_per_period"], limit["period"]), (50, 10))
        self.assertIn("rate=5r/s", outputs["nginx/agentic-scanner-defense.conf"])
        self.assertIn("burst=50", outputs["nginx/agentic-scanner-defense-server.conf"])


if __name__ == "__main__":
    unittest.main()
