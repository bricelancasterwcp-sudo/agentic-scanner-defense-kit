import re
import unittest
from pathlib import Path

from helpers import ROOT

SKIP_DIRS = {".git", "__pycache__"}
EM_DASH = chr(0x2014)
EN_DASH = chr(0x2013)
ESCAPED_EM_DASH = chr(92) + "u20" + "14"
# Built from fragments so this file does not contain the strings it forbids.
PERSONAL = ["castle" + "vtt", "barbs" + "bitsy", "heidis" + "canine", "twisted" + "sister", "si" + "forge", "brice" + "lancaster" + "wcp", "play." + "castle"]
SECRET_PATTERNS = [
    r"gh[pousr]_[A-Za-z0-9]{20,}",
    r"github_pat_[A-Za-z0-9_]{20,}",
    r"AKIA[0-9A-Z]{16}",
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    r"xox[abprs]-[A-Za-z0-9-]{10,}",
    r"sk-[A-Za-z0-9]{20,}",
    r"eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.",
    r"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*['\"][^'\"\s]{12,}['\"]",
]


def repo_files():
    for path in sorted(ROOT.rglob("*")):
        if path.is_file() and not (set(path.relative_to(ROOT).parts) & SKIP_DIRS):
            yield path


def text_files():
    for path in repo_files():
        if path.suffix in {".pyc"}:
            continue
        yield path


class HygieneTests(unittest.TestCase):
    def test_no_em_dashes_anywhere(self):
        for path in text_files():
            text = path.read_text(encoding="utf-8")
            self.assertTrue(EM_DASH not in text, str(path.relative_to(ROOT)))
            self.assertTrue(ESCAPED_EM_DASH not in text, str(path.relative_to(ROOT)))

    def test_no_en_dashes_or_other_non_ascii(self):
        for path in text_files():
            data = path.read_bytes()
            try:
                data.decode("ascii")
            except UnicodeDecodeError as error:
                self.fail("%s has non ASCII text near byte %d" % (path.relative_to(ROOT), error.start))

    def test_no_personal_domains_or_names(self):
        for path in text_files():
            lowered = path.read_text(encoding="utf-8").lower()
            for needle in PERSONAL:
                self.assertNotIn(needle, lowered, "%s mentions %s" % (path.relative_to(ROOT), needle))

    def test_no_secrets(self):
        for path in text_files():
            if path.name == "test_hygiene.py":
                continue
            text = path.read_text(encoding="utf-8")
            for pattern in SECRET_PATTERNS:
                self.assertIsNone(re.search(pattern, text), "%s matches %s" % (path.relative_to(ROOT), pattern))

    def test_only_example_hosts_in_the_shareable_rules(self):
        import json
        site = json.loads((ROOT / "rules" / "rules.json").read_text())["site"]
        for key in ("hosts", "api_hosts", "private_hosts"):
            for host in site[key]:
                self.assertTrue(host == "example.com" or host.endswith(".example.com"), host)

    def test_license_is_apache_with_the_right_copyright(self):
        text = (ROOT / "LICENSE").read_text()
        self.assertIn("Apache License", text)
        self.assertIn("Version 2.0, January 2004", text)
        self.assertIn("Copyright 2026 Brice Lancaster", text)

    def test_required_files_exist(self):
        for relative in [
            "LICENSE", "README.md", "docs/artex-profile.md", "docs/limitations.md", "docs/operator-checklist.md",
            "rules/rules.json", "rules/zones.example.json", "scripts/generate.py", "scripts/verify_deploy.py",
            "detector/scan_logs.py",
            "generated/cloudflare/custom-rules.json", "generated/cloudflare/waf-expressions.md",
            "generated/nginx/agentic-scanner-defense.conf", "generated/caddy/agentic-scanner-defense.caddy",
        ]:
            self.assertTrue((ROOT / relative).is_file(), relative)
        self.assertTrue(any((ROOT / "generated" / "sigma").glob("*.yml")))

    def test_relative_markdown_links_resolve(self):
        link = re.compile(r"\]\(([^)#\s]+)(?:#[^)]*)?\)")
        for path in repo_files():
            if path.suffix != ".md":
                continue
            for target in link.findall(path.read_text(encoding="utf-8")):
                if re.match(r"^[a-z]+:", target):
                    continue
                self.assertTrue((path.parent / target).exists(), "%s links to missing %s" % (path.relative_to(ROOT), target))

    def test_python_files_are_standard_library_only(self):
        import ast
        import sys
        stdlib = set(sys.stdlib_module_names)
        local = {"helpers", "make_fixtures"}
        for path in repo_files():
            if path.suffix != ".py":
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    names = [node.module.split(".")[0]]
                for name in names:
                    optional = path.name == "test_outputs.py" and name == "yaml"
                    self.assertTrue(name in stdlib or name in local or optional, "%s imports %s" % (path.name, name))

    def test_no_auto_ban_code_in_the_kit(self):
        for relative in ["detector/scan_logs.py", "scripts/generate.py", "scripts/verify_deploy.py"]:
            text = (ROOT / relative).read_text()
            for forbidden in ["subprocess", "os.system", "iptables", "nft ", "fail2ban"]:
                self.assertNotIn(forbidden, text, "%s: %s" % (relative, forbidden))


if __name__ == "__main__":
    unittest.main()
