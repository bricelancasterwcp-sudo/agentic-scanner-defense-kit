"""Shared test helpers: repo paths, a small Cloudflare expression evaluator,
and a reader for the generated nginx maps. Standard library only."""

import importlib.util
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
RULES_PATH = ROOT / "rules" / "rules.json"


def load_module(name, relative):
    spec = importlib.util.spec_from_file_location(name, str(ROOT / relative))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def load_rules():
    with open(RULES_PATH, encoding="utf-8") as handle:
        return json.load(handle)


# ---------------------------------------------------------------------------
# Cloudflare expression evaluator (the subset the kit emits)
# ---------------------------------------------------------------------------

TOKEN_RE = re.compile(r'\s*(?:(?P<string>"(?:[^"\\]|\\.)*")|(?P<punct>[(){},])|(?P<word>[A-Za-z_][A-Za-z0-9_.]*))')
KEYWORDS = {"and", "or", "not", "in", "contains", "eq"}
FUNCTIONS = {"lower", "starts_with"}
FIELDS = {"http.host", "http.request.uri.path", "http.request.uri", "http.request.method", "http.user_agent"}


class ExpressionError(ValueError):
    pass


def tokenize(text):
    tokens = []
    position = 0
    text = text.rstrip()
    while position < len(text):
        match = TOKEN_RE.match(text, position)
        if not match or match.end() == position:
            raise ExpressionError("cannot tokenize at %r" % text[position : position + 20])
        kind = match.lastgroup
        tokens.append((kind, match.group(kind)))
        position = match.end()
    return tokens


class Parser(object):
    def __init__(self, tokens, env):
        self.tokens = tokens
        self.index = 0
        self.env = env

    def peek(self):
        return self.tokens[self.index] if self.index < len(self.tokens) else (None, None)

    def take(self):
        token = self.peek()
        self.index += 1
        return token

    def expect(self, value):
        kind, text = self.take()
        if text != value:
            raise ExpressionError("expected %r, got %r" % (value, text))

    def parse(self):
        value = self.parse_or()
        if self.index != len(self.tokens):
            raise ExpressionError("trailing tokens")
        return value

    def parse_or(self):
        value = self.parse_and()
        while self.peek() == ("word", "or"):
            self.take()
            right = self.parse_and()
            value = value or right
        return value

    def parse_and(self):
        value = self.parse_not()
        while self.peek() == ("word", "and"):
            self.take()
            right = self.parse_not()
            value = value and right
        return value

    def parse_not(self):
        if self.peek() == ("word", "not"):
            self.take()
            return not self.parse_not()
        return self.parse_compare()

    def parse_compare(self):
        left = self.parse_term()
        kind, text = self.peek()
        if kind == "word" and text in ("in", "contains", "eq"):
            self.take()
            right = self.parse_term()
            if text == "in":
                if not isinstance(right, list):
                    raise ExpressionError("in needs a set")
                return left in right
            if text == "contains":
                return right in left
            return left == right
        return left

    def parse_term(self):
        kind, text = self.take()
        if kind == "string":
            return json.loads(text)
        if text == "(":
            value = self.parse_or()
            self.expect(")")
            return value
        if text == "{":
            items = []
            while self.peek() != ("punct", "}"):
                kind, text = self.take()
                if kind != "string":
                    raise ExpressionError("set items must be strings")
                items.append(json.loads(text))
            self.take()
            return items
        if kind == "word" and text not in KEYWORDS:
            if self.peek() == ("punct", "("):
                if text not in FUNCTIONS:
                    raise ExpressionError("unknown function %s" % text)
                self.take()
                args = [self.parse_or()]
                while self.peek() == ("punct", ","):
                    self.take()
                    args.append(self.parse_or())
                self.expect(")")
                if text == "lower":
                    return args[0].lower()
                return args[0].startswith(args[1])
            if text not in FIELDS:
                raise ExpressionError("unknown field %s" % text)
            return self.env[text]
        raise ExpressionError("unexpected token %r" % text)


def cf_eval(expression, host="example.com", path="/", method="GET", ua="Mozilla/5.0", query=""):
    env = {
        "http.host": host,
        "http.request.uri.path": path,
        "http.request.uri": path + ("?" + query if query else ""),
        "http.request.method": method,
        "http.user_agent": ua,
    }
    return bool(Parser(tokenize(expression), env).parse())


# ---------------------------------------------------------------------------
# nginx map reader
# ---------------------------------------------------------------------------

MAP_RE = re.compile(r"^map\s+(\"[^\"]+\"|\$\w+)\s+\$(\w+)\s*\{\n(.*?)\n\}", re.S | re.M)


def parse_nginx_maps(text):
    maps = {}
    for source, name, body in MAP_RE.findall(text):
        entries = []
        for line in body.splitlines():
            line = line.strip()
            if not line:
                continue
            key, _, value = line.rstrip(";").rpartition(" ")
            key = key.strip()
            if key.startswith('"') and key.endswith('"'):
                key = key[1:-1]
            entries.append((key, value))
        maps[name] = (source.strip('"'), entries)
    return maps


def nginx_lookup(maps, name, value):
    source, entries = maps[name]
    default = "0"
    for key, result in entries:
        if key == "default":
            default = result
        elif key.startswith("~*"):
            if re.search(key[2:], value, re.I):
                return result
        elif key.startswith("~"):
            if re.search(key[1:], value):
                return result
        elif key == value:
            return result
    return default
