import ipaddress
import re
import unittest

from helpers import FIXTURES, load_module

make = load_module("kit_make_fixtures", "tests/make_fixtures.py")

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8", "2001:db8::/32")]


class FixtureTests(unittest.TestCase):
    def test_committed_fixtures_match_the_generator(self):
        built = make.build()
        self.assertEqual(sorted(built), sorted(p.name for p in FIXTURES.iterdir() if p.suffix in (".log", ".jsonl")))
        for name, text in built.items():
            self.assertEqual((FIXTURES / name).read_text(), text, name)

    def test_generator_is_deterministic(self):
        self.assertEqual(make.build(), make.build())

    def test_only_documentation_addresses_are_used(self):
        pattern = re.compile(r"(?<![/\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
        for path in FIXTURES.iterdir():
            if path.suffix not in (".log", ".jsonl"):
                continue
            for match in pattern.findall(path.read_text()):
                try:
                    address = ipaddress.ip_address(match)
                except ValueError:
                    continue
                self.assertTrue(any(address in net for net in DOC_NETS), "%s: %s" % (path.name, match))

    def test_fixtures_are_ascii(self):
        for path in FIXTURES.rglob("*"):
            if path.is_file():
                path.read_bytes().decode("ascii")


if __name__ == "__main__":
    unittest.main()
