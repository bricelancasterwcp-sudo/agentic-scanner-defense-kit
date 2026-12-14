#!/usr/bin/env python3
"""Compare deployed Cloudflare rules with the rules generated from rules.json.

This command predicts the expected custom rules and rate limit rule, fetches
each zone's live entrypoint rulesets, and prints a conditions table. It is a
read-only check: every Cloudflare and probe request uses GET, and the API
token is never printed.

Usage:
  python3 scripts/verify_deploy.py --zones zones.json
  python3 scripts/verify_deploy.py --zones zones.json --json
  python3 scripts/verify_deploy.py --zones zones.json --probe

CLOUDFLARE_API_TOKEN must be set to a token with Zone WAF Read.
Exit 0 when every condition passes, 1 when a condition fails, 2 when the
command cannot start.
"""

import argparse
import http.client
import importlib.util
import json
import os
import re
import socket
import ssl
import sys
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RULES = ROOT / "rules" / "rules.json"
API_HOST = "api.cloudflare.com"
API_ROOT = "https://api.cloudflare.com/client/v4"
PHASE_CUSTOM = "http_request_firewall_custom"
PHASE_RATE = "http_ratelimit"
USER_AGENT = "agentic-scanner-defense-kit-verify"
API_MAX_BYTES = 2000000
PROBE_MAX_BYTES = 4096
DETAIL_MAX = 500
ZONE_FIELDS = {
    "name",
    "id",
    "keep_rules",
    "fail_on_extra",
    "actions",
    "probe_url",
    "origin",
    "skip_probes",
}
ENTRYPOINT_PATH = re.compile(
    r"^/zones/[0-9a-f]{32}/rulesets/phases/(http_request_firewall_custom|http_ratelimit)/entrypoint$"
)
ZONE_ID = re.compile(r"^[0-9a-fA-F]{32}$")
ACTION_NAME = re.compile(r"^[a-z0-9_]{1,64}$")
CLOSED_MARKERS = (
    "connection reset",
    "connection aborted",
    "broken pipe",
    "closed connection",
    "remote end closed",
    "unexpected eof",
    "eof occurred",
    "empty reply",
)


class ConfigError(ValueError):
    """Raised when the zones file cannot be used."""


class CloudflareError(Exception):
    """A Cloudflare read failed. status 0 means the request did not complete."""

    def __init__(self, status, message):
        self.status = status
        self.message = message
        super(CloudflareError, self).__init__(message)


def load_generator():
    path = Path(__file__).resolve().parent / "generate.py"
    name = "verify_kit_generate"
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


generator = load_generator()


def one_line(value):
    return " ".join(str(value).split())


def redact(text, secret):
    if not secret or len(secret) < 8 or not text:
        return text
    return text.replace(secret, "[redacted]")


def finish_detail(detail, token):
    text = redact(one_line(detail), token)
    if len(text) > DETAIL_MAX:
        return text[:DETAIL_MAX]
    return text


def condition(type_name, ok, detail):
    return {
        "type": type_name,
        "status": "Pass" if ok else "Fail",
        "detail": one_line(detail),
    }


def seal(conditions, token):
    sealed = []
    for row in conditions:
        sealed.append({
            "type": row["type"],
            "status": row["status"],
            "detail": finish_detail(row["detail"], token),
        })
    return sealed


def normalize_expression(expression):
    return " ".join(expression.split())


def as_int(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return None


def plural(count, word):
    if count == 1:
        return "1 %s" % word
    return "%d %ss" % (count, word)


# ---------------------------------------------------------------------------
# HTTP: GET only. request() refuses every other method before any socket.
# ---------------------------------------------------------------------------

def http_get(url, headers, timeout, max_bytes):
    """Send one GET and return (status, body). Does not follow redirects."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise OSError("refusing URL")
    if parsed.username or parsed.password:
        raise OSError("refusing URL with credentials")
    path = parsed.path or "/"
    if parsed.query:
        path = path + "?" + parsed.query
    port = parsed.port
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    if parsed.scheme == "https":
        context = ssl.create_default_context()
        connection = http.client.HTTPSConnection(parsed.hostname, port, timeout=timeout, context=context)
    else:
        connection = http.client.HTTPConnection(parsed.hostname, port, timeout=timeout)
    try:
        connection.request("GET", path, body=None, headers=headers)
        response = connection.getresponse()
        body = response.read(max_bytes + 1)
        if len(body) > max_bytes:
            raise OSError("response exceeded %d bytes" % max_bytes)
        return response.status, body
    finally:
        connection.close()


def request(method, url, headers, timeout, transport, max_bytes):
    if method != "GET":
        raise RuntimeError("refusing a request that is not a read")
    if transport is None:
        return http_get(url, headers, timeout, max_bytes)
    return transport(url, headers, timeout)


class CloudflareClient(object):
    def __init__(self, token, transport=None, timeout=20):
        self.token = token
        self.transport = transport
        self.timeout = timeout

    def get_json(self, path):
        if not isinstance(path, str) or ENTRYPOINT_PATH.match(path) is None:
            raise RuntimeError("refusing a path that is not a phase entrypoint")
        url = API_ROOT + path
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or parsed.hostname != API_HOST:
            raise RuntimeError("refusing a Cloudflare host that is not api.cloudflare.com")
        headers = {
            "Authorization": "Bearer " + self.token,
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        try:
            status, body = request("GET", url, headers, self.timeout, self.transport, API_MAX_BYTES)
        except (OSError, http.client.HTTPException) as error:
            raise CloudflareError(0, finish_detail(error, self.token))
        if not isinstance(status, int) or not isinstance(body, (bytes, bytearray)):
            raise CloudflareError(0, "Cloudflare client returned an unexpected response")
        message = message_from_body(status, body, self.token)
        if status == 404:
            raise CloudflareError(404, message)
        if status != 200:
            raise CloudflareError(status, message)
        try:
            payload = json.loads(bytes(body).decode("utf-8"))
        except (ValueError, UnicodeError):
            raise CloudflareError(status, "HTTP %s" % status)
        if not isinstance(payload, dict):
            raise CloudflareError(status, "HTTP %s" % status)
        if payload.get("success") is False:
            raise CloudflareError(status, message_from_payload(status, payload, self.token))
        return payload


def message_from_payload(status, payload, token):
    parts = []
    errors = payload.get("errors") if isinstance(payload, dict) else None
    if isinstance(errors, list):
        for item in errors:
            if isinstance(item, dict) and isinstance(item.get("message"), str):
                parts.append(item["message"])
    if parts:
        text = "HTTP %s: %s" % (status, "; ".join(parts))
    else:
        text = "HTTP %s" % status
    return finish_detail(text, token)


def message_from_body(status, body, token):
    try:
        payload = json.loads(bytes(body).decode("utf-8"))
    except (ValueError, UnicodeError, TypeError):
        return "HTTP %s" % status
    if not isinstance(payload, dict):
        return "HTTP %s" % status
    return message_from_payload(status, payload, token)


def rules_from_payload(payload):
    result = payload.get("result")
    if not isinstance(result, dict):
        raise CloudflareError(200, "Cloudflare response did not include a ruleset")
    rules = result.get("rules", [])
    if rules is None:
        rules = []
    if not isinstance(rules, list):
        raise CloudflareError(200, "Cloudflare response rules field was not a list")
    return rules


def fetch_phase(client, zone_id, phase_name):
    path = "/zones/%s/rulesets/phases/%s/entrypoint" % (zone_id, phase_name)
    try:
        payload = client.get_json(path)
        rules = rules_from_payload(payload)
    except CloudflareError as error:
        return Phase(error=error, missing=(error.status == 404))
    return Phase(rules=rules)


class Phase(object):
    def __init__(self, rules=None, error=None, missing=False):
        self.rules = rules
        self.error = error
        self.missing = missing


def hard_error(phase):
    return phase.error is not None and not phase.missing


# ---------------------------------------------------------------------------
# Zones file
# ---------------------------------------------------------------------------

def load_zones(path):
    with open(path, encoding="utf-8") as handle:
        try:
            data = json.load(handle)
        except ValueError:
            raise ConfigError("zones file is not valid JSON")
    if not isinstance(data, dict):
        raise ConfigError("zones file must contain a JSON object")
    unknown = [key for key in data if key != "zones" and not str(key).startswith("_")]
    if unknown:
        raise ConfigError("unknown zones file field: %s" % unknown[0])
    zones = data.get("zones")
    if not isinstance(zones, list) or not zones:
        raise ConfigError("zones must be a non-empty list")
    loaded = []
    seen = set()
    for index, zone in enumerate(zones):
        parsed = parse_zone(zone, index)
        if parsed["id"] in seen:
            raise ConfigError("duplicate zone id: %s" % parsed["id"])
        seen.add(parsed["id"])
        loaded.append(parsed)
    return loaded


def parse_zone(zone, index):
    where = "zones[%d]" % index
    if not isinstance(zone, dict):
        raise ConfigError("%s must be an object" % where)
    unknown = [key for key in zone if key not in ZONE_FIELDS and not str(key).startswith("_")]
    if unknown:
        raise ConfigError("%s has unknown field: %s" % (where, unknown[0]))
    zone_id = zone.get("id")
    if not isinstance(zone_id, str) or ZONE_ID.match(zone_id) is None:
        raise ConfigError("%s.id must be a 32 character hex zone id" % where)
    name = zone.get("name", zone_id)
    if not isinstance(name, str) or not name.strip() or any(ord(char) < 32 for char in name):
        raise ConfigError("%s.name must be a single line" % where)
    keep = zone.get("keep_rules", [])
    if not isinstance(keep, list) or any(not _keep_item_ok(item) for item in keep):
        raise ConfigError("%s.keep_rules must be a list of single line strings" % where)
    fail_on_extra = zone.get("fail_on_extra", False)
    if not isinstance(fail_on_extra, bool):
        raise ConfigError("%s.fail_on_extra must be true or false" % where)
    actions = zone.get("actions", {})
    if not isinstance(actions, dict):
        raise ConfigError("%s.actions must be an object" % where)
    clean_actions = {}
    for ref, action in actions.items():
        if not isinstance(ref, str) or not isinstance(action, str) or ACTION_NAME.match(action) is None:
            raise ConfigError("%s.actions values must be action names" % where)
        clean_actions[ref] = action
    skip_probes = zone.get("skip_probes", False)
    if not isinstance(skip_probes, bool):
        raise ConfigError("%s.skip_probes must be true or false" % where)
    probe_url = zone.get("probe_url")
    if probe_url is not None:
        if not isinstance(probe_url, str):
            raise ConfigError("%s.probe_url must be a URL" % where)
        probe_url = validate_probe_url(probe_url, where)
    origin = zone.get("origin")
    if origin is not None:
        if not isinstance(origin, str):
            raise ConfigError("%s.origin must be host:port" % where)
        origin = parse_origin(origin, where)
    return {
        "id": zone_id.lower(),
        "name": name.strip(),
        "keep_rules": [item.strip() for item in keep],
        "fail_on_extra": fail_on_extra,
        "actions": clean_actions,
        "skip_probes": skip_probes,
        "probe_url": probe_url,
        "origin": origin,
    }


def _keep_item_ok(item):
    return isinstance(item, str) and item.strip() and len(item) <= 200 and all(ord(char) >= 32 for char in item)


def validate_probe_url(url, where):
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme not in ("https", "http"):
        raise ConfigError("%s.probe_url must start with https:// or http://" % where)
    if parsed.username or parsed.password:
        raise ConfigError("%s.probe_url must not contain credentials" % where)
    if not parsed.hostname:
        raise ConfigError("%s.probe_url must include a host" % where)
    if parsed.query or parsed.fragment:
        raise ConfigError("%s.probe_url must not include a query or fragment" % where)
    path = parsed.path or "/"
    if not path.startswith("/"):
        raise ConfigError("%s.probe_url path must start with /" % where)
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))


def parse_origin(value, where):
    text = value.strip()
    if "://" in text or "/" in text:
        raise ConfigError("%s.origin must be host:port" % where)
    host, sep, port_text = text.rpartition(":")
    if not sep or not host or not port_text.isdigit():
        raise ConfigError("%s.origin must be host:port" % where)
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host or any(ord(char) < 32 for char in host):
        raise ConfigError("%s.origin must be host:port" % where)
    port = int(port_text)
    if port < 1 or port > 65535:
        raise ConfigError("%s.origin port is out of range" % where)
    return host, port


def check_action_refs(zones, expected_custom, expected_rate):
    known = set(rule["ref"] for rule in expected_custom)
    known.add(expected_rate["ref"])
    for zone in zones:
        for ref in zone["actions"]:
            if ref not in known:
                raise ConfigError("unknown rule ref in actions for zone %s: %s" % (zone["name"], ref))


# ---------------------------------------------------------------------------
# Compare predicted rules with the live ruleset
# ---------------------------------------------------------------------------

def match_rules(expected, observed):
    """Pair each expected rule with one observed rule that has the same expression."""
    used = set()
    normalized = []
    for index, rule in enumerate(observed):
        expression = rule.get("expression") if isinstance(rule, dict) else ""
        if not isinstance(expression, str):
            expression = ""
        normalized.append((index, normalize_expression(expression)))
    pairs = []
    for exp in expected:
        want = normalize_expression(exp["expression"])
        found = None
        for index, expression in normalized:
            if index in used:
                continue
            if expression == want:
                found = (index, observed[index])
                used.add(index)
                break
        pairs.append((exp, found))
    return pairs, used


def readable_rules(phase):
    if phase.error is not None or not isinstance(phase.rules, list):
        return None
    if any(not isinstance(rule, dict) for rule in phase.rules):
        return None
    return phase.rules


def order_problem(pairs):
    ranked = []
    for exp, found in pairs:
        if found is None:
            continue
        ranked.append((found[0], exp["ref"]))
    if len(ranked) < 2:
        return None
    if [index for index, ref in ranked] == sorted(index for index, ref in ranked):
        return None
    live = [ref for index, ref in sorted(ranked)]
    return "out of order: " + ", ".join(live)


def compare_custom(expected, phase, actions):
    if phase.missing:
        return [
            condition("custom_rules", False, "no entrypoint ruleset for http_request_firewall_custom"),
            condition("actions", False, "no kit rules found"),
        ]
    if phase.error is not None:
        return [
            condition("custom_rules", False, phase.error.message),
            condition("actions", False, "not checked: " + phase.error.message),
        ]
    rules = readable_rules(phase)
    if rules is None:
        return [
            condition("custom_rules", False, "custom ruleset could not be read"),
            condition("actions", False, "custom ruleset could not be read"),
        ]
    pairs, used = match_rules(expected, rules)
    missing = [exp["ref"] for exp, found in pairs if found is None]
    disabled = [exp["ref"] for exp, found in pairs if found is not None and found[1].get("enabled", True) is False]
    parts = []
    if missing:
        parts.append("missing: " + ", ".join(missing))
    if disabled:
        parts.append("disabled: " + ", ".join(disabled))
    if not (missing and len(missing) == len(expected)):
        order = order_problem(pairs)
        if order:
            parts.append(order)
    if parts:
        custom = condition("custom_rules", False, "; ".join(parts))
    else:
        custom = condition("custom_rules", True, "%d kit rules present, in order" % len(expected))
    return [custom, action_condition(pairs, actions)]


def action_condition(pairs, actions):
    mismatches = []
    matched_actions = []
    for exp, found in pairs:
        if found is None:
            continue
        expected_action = actions.get(exp["ref"], exp["action"])
        actual = found[1].get("action")
        matched_actions.append(actual if isinstance(actual, str) else "unknown")
        if actual != expected_action:
            mismatches.append("%s is %s, expected %s" % (exp["ref"], actual, expected_action))
    if not matched_actions:
        return condition("actions", False, "no kit rules found")
    if mismatches:
        return condition("actions", False, "; ".join(mismatches))
    return condition("actions", True, "kit order: " + ", ".join(matched_actions))


def compare_rate(expected, phase, actions):
    if phase.missing:
        return condition("rate_limit", False, "no entrypoint ruleset for http_ratelimit")
    if phase.error is not None:
        return condition("rate_limit", False, phase.error.message)
    rules = readable_rules(phase)
    if rules is None:
        return condition("rate_limit", False, "rate limit ruleset could not be read")
    pairs, used = match_rules([expected], rules)
    found = pairs[0][1]
    if found is None:
        if not rules:
            return condition("rate_limit", False, "rate limit rule is not deployed")
        labels = "; ".join(rule_label(rule, "rate limit") for rule in rules)
        return condition("rate_limit", False, "no live rate limit rule matches the generated expression (live: %s)" % labels)
    rule = found[1]
    problems = []
    if rule.get("enabled", True) is False:
        problems.append("disabled")
    expected_action = actions.get(expected["ref"], expected["action"])
    actual_action = rule.get("action")
    if actual_action != expected_action:
        problems.append("action is %s, expected %s" % (actual_action, expected_action))
    ratelimit = rule.get("ratelimit")
    if not isinstance(ratelimit, dict):
        problems.append("rate limit parameters are missing")
        ratelimit = {}
    expected_limit = expected["ratelimit"]
    for key in ("requests_per_period", "period", "mitigation_timeout"):
        actual = as_int(ratelimit.get(key))
        if actual != expected_limit[key]:
            problems.append("%s is %s, expected %s" % (key, ratelimit.get(key), expected_limit[key]))
    chars = ratelimit.get("characteristics")
    if not isinstance(chars, list) or not all(isinstance(item, str) for item in chars):
        problems.append("characteristics are missing")
        chars = []
    elif "ip.src" not in chars:
        shown = ", ".join(chars) if chars else "none"
        problems.append("characteristics are %s, expected to include ip.src" % shown)
    if problems:
        return condition("rate_limit", False, "; ".join(str(item) for item in problems))
    detail = "%d requests per %d seconds, %s for %d seconds, counting by %s" % (
        expected_limit["requests_per_period"],
        expected_limit["period"],
        actual_action,
        expected_limit["mitigation_timeout"],
        ", ".join(chars),
    )
    return condition("rate_limit", True, detail)


def rule_label(rule, kind):
    description = rule.get("description")
    if not isinstance(description, str) or not description.strip():
        description = "(no description)"
    action = rule.get("action")
    if not isinstance(action, str) or not action:
        action = "unknown"
    return "%s [%s, %s]" % (one_line(description), one_line(action), kind)


def description_text(rule):
    description = rule.get("description")
    if not isinstance(description, str):
        return ""
    return description.lower()


def collect_extras(expected, phase, kind):
    """Return (items, unreadable). A missing entrypoint has no extras."""
    if phase.missing:
        return [], False
    if phase.error is not None:
        return [], True
    rules = readable_rules(phase)
    if rules is None:
        return [], True
    pairs, used = match_rules(expected, rules)
    items = []
    for index, rule in enumerate(rules):
        if index not in used:
            items.append((rule, kind))
    return items, False


def compare_extras(expected_custom, expected_rate, custom_phase, rate_phase, zone):
    items = []
    unread = []
    custom_items, custom_unread = collect_extras(expected_custom, custom_phase, "custom")
    rate_items, rate_unread = collect_extras([expected_rate], rate_phase, "rate limit")
    items.extend(custom_items)
    items.extend(rate_items)
    if custom_unread:
        unread.append("custom rules were not read")
    if rate_unread:
        unread.append("rate limit rules were not read")
    kept = []
    unexpected = []
    missing_keep = []
    used_items = set()
    for needle in zone["keep_rules"]:
        found = None
        for index, (rule, kind) in enumerate(items):
            if index in used_items:
                continue
            if needle.lower() in description_text(rule):
                found = index
                break
        if found is None:
            missing_keep.append(needle)
        else:
            used_items.add(found)
            kept.append(items[found])
    for index, item in enumerate(items):
        if index not in used_items:
            unexpected.append(item)
    parts = []
    if kept:
        parts.append("kept: " + "; ".join(rule_label(rule, kind) for rule, kind in kept))
    if unexpected:
        parts.append("extra: " + "; ".join(rule_label(rule, kind) for rule, kind in unexpected))
    if missing_keep:
        parts.append("missing kept rule: " + ", ".join(missing_keep))
    if unread:
        parts.extend(unread)
    if not parts:
        parts.append("none")
    failed = bool(missing_keep) or bool(unread) or (zone["fail_on_extra"] and bool(unexpected))
    return condition("extra_rules", not failed, "; ".join(parts))


def combined_error(custom_phase, rate_phase):
    message = custom_phase.error.message
    other = rate_phase.error.message
    if other and other != message:
        return message + "; " + other
    return message


def evaluate_zone(zone, expected_custom, expected_rate, custom_phase, rate_phase, probe_rows):
    if hard_error(custom_phase) and hard_error(rate_phase):
        conditions = [condition("cloudflare_api", False, combined_error(custom_phase, rate_phase))]
    else:
        conditions = compare_custom(expected_custom, custom_phase, zone["actions"])
        conditions.append(compare_rate(expected_rate, rate_phase, zone["actions"]))
        conditions.append(compare_extras(expected_custom, expected_rate, custom_phase, rate_phase, zone))
    conditions.extend(probe_rows)
    return conditions


# ---------------------------------------------------------------------------
# Optional public probes
# ---------------------------------------------------------------------------

def replace_path(url, path):
    parsed = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))


def fetch_probe(url, user_agent, timeout, transport):
    headers = {"User-Agent": user_agent, "Accept": "*/*"}
    try:
        status, body = request("GET", url, headers, timeout, transport, PROBE_MAX_BYTES)
    except (OSError, http.client.HTTPException) as error:
        return None, error
    return status, None


def is_timeout(error):
    if isinstance(error, socket.timeout):
        return True
    return "timed out" in str(error).lower()


def is_closed(error):
    if isinstance(error, (ConnectionResetError, BrokenPipeError, ConnectionAbortedError)):
        return True
    text = str(error).lower()
    return any(marker in text for marker in CLOSED_MARKERS)


def judge_root(url, status, error):
    target = "GET %s" % url
    if error is None and status == 200:
        return True, "%s returned 200" % target
    if error is not None and is_timeout(error):
        return False, "%s timed out" % target
    if error is not None:
        return False, "%s failed: %s" % (target, error.__class__.__name__)
    return False, "%s returned %s, expected 200" % (target, status)


def judge_blocked(url, status, error, scanner):
    if scanner:
        target = "GET %s with scanner User-Agent" % url
    else:
        target = "GET %s" % url
    if error is None and status in (403, 444):
        return True, "%s returned %s" % (target, status)
    if error is not None and is_closed(error):
        return True, "%s closed the connection" % target
    if error is not None and is_timeout(error):
        return False, "%s timed out" % target
    if error is not None:
        return False, "%s failed: %s" % (target, error.__class__.__name__)
    return False, "%s returned %s, expected 403 or 444" % (target, status)


def probe_origin(host, port, timeout, connect):
    opener = connect or socket.create_connection
    label = "%s:%d" % (host, port)
    try:
        sock = opener((host, port), timeout)
    except socket.timeout:
        return condition("probe_origin", True, "%s did not accept a TCP connection (timed out)" % label)
    except OSError as error:
        if isinstance(error, ConnectionRefusedError):
            reason = "connection refused"
        else:
            reason = "could not connect"
        return condition("probe_origin", True, "%s did not accept a TCP connection (%s)" % (label, reason))
    closer = getattr(sock, "close", None)
    if closer is not None:
        try:
            closer()
        except OSError:
            pass
    return condition("probe_origin", False, "%s accepted a TCP connection" % label)


def run_probes(zone, rules, timeout, transport, connect):
    if zone["skip_probes"]:
        return []
    if not zone["probe_url"]:
        return [condition("probe_root", False, "probe_url is not set for this zone")]
    rows = []
    root_url = zone["probe_url"]
    path_url = replace_path(root_url, rules["probe_paths"]["exact"][0])
    scanner_ua = rules["scanner_user_agents"][0] + "/1.9"
    status, error = fetch_probe(root_url, USER_AGENT, timeout, transport)
    ok, detail = judge_root(root_url, status, error)
    rows.append(condition("probe_root", ok, detail))
    status, error = fetch_probe(path_url, USER_AGENT, timeout, transport)
    ok, detail = judge_blocked(path_url, status, error, False)
    rows.append(condition("probe_path", ok, detail))
    status, error = fetch_probe(root_url, scanner_ua, timeout, transport)
    ok, detail = judge_blocked(root_url, status, error, True)
    rows.append(condition("probe_scanner_ua", ok, detail))
    if zone["origin"]:
        host, port = zone["origin"]
        rows.append(probe_origin(host, port, timeout, connect))
    return rows


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def build_report(rules, zones, expected_custom, expected_rate, client, probe, timeout, transport, connect):
    zones_out = []
    for zone in zones:
        custom_phase = fetch_phase(client, zone["id"], PHASE_CUSTOM)
        rate_phase = fetch_phase(client, zone["id"], PHASE_RATE)
        probe_rows = run_probes(zone, rules, timeout, transport, connect) if probe else []
        conditions = evaluate_zone(zone, expected_custom, expected_rate, custom_phase, rate_phase, probe_rows)
        conditions = seal(conditions, client.token)
        zones_out.append({
            "name": zone["name"],
            "id": zone["id"],
            "ok": all(row["status"] == "Pass" for row in conditions),
            "conditions": conditions,
        })
    failed_zones = sum(1 for zone in zones_out if not zone["ok"])
    failed_conditions = sum(1 for zone in zones_out for row in zone["conditions"] if row["status"] != "Pass")
    version = rules.get("kit_version", "unknown")
    return {
        "ok": failed_conditions == 0,
        "kit_version": version if isinstance(version, str) else "unknown",
        "summary": {
            "zones": len(zones_out),
            "failed_zones": failed_zones,
            "failed_conditions": failed_conditions,
        },
        "zones": zones_out,
    }


def format_zone(zone):
    rows = zone["conditions"]
    type_width = max([len("TYPE")] + [len(row["type"]) for row in rows])
    status_width = max([len("STATUS")] + [len(row["status"]) for row in rows])
    lines = ["zone %s (%s)" % (zone["name"], zone["id"]), "Conditions"]
    lines.append("%s  %s  %s" % ("TYPE".ljust(type_width), "STATUS".ljust(status_width), "DETAIL"))
    for row in rows:
        lines.append("%s  %s  %s" % (row["type"].ljust(type_width), row["status"].ljust(status_width), row["detail"]))
    return "\n".join(lines)


def format_text(report):
    parts = ["rules %s" % report["kit_version"]]
    for zone in report["zones"]:
        parts.append(format_zone(zone))
    summary = report["summary"]
    if report["ok"]:
        parts.append("ok: %s" % plural(summary["zones"], "zone"))
    else:
        parts.append("failed: %d of %s, %s" % (
            summary["failed_zones"],
            plural(summary["zones"], "zone"),
            plural(summary["failed_conditions"], "condition"),
        ))
    return "\n\n".join(parts) + "\n"


def format_json(report):
    return json.dumps(report, indent=2) + "\n"


def build_parser():
    parser = argparse.ArgumentParser(
        description="Compare deployed Cloudflare rules with rules.json. Read only."
    )
    parser.add_argument("--zones", required=True, help="path to the zones file")
    parser.add_argument("--rules", default=str(DEFAULT_RULES), help="path to rules.json")
    parser.add_argument("--probe", action="store_true", help="GET the public site and, when origin is set, try a TCP connection")
    parser.add_argument("--json", dest="json_output", action="store_true", help="print JSON instead of the conditions table")
    parser.add_argument("--timeout", type=float, default=20, help="seconds to wait on each request and origin connection (default 20)")
    return parser


def main(argv=None, env=None, transport=None, connect=None):
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as error:
        code = error.code
        if code is None:
            return 0
        return int(code)
    if args.timeout <= 0:
        print("error: timeout must be greater than zero", file=sys.stderr)
        return 2
    environment = os.environ if env is None else env
    try:
        rules = generator.load_rules(args.rules)
        zones = load_zones(args.zones)
        expected_custom = generator.cloudflare_rules(rules)
        expected_rate = generator.cloudflare_rate_limit(rules)
        check_action_refs(zones, expected_custom, expected_rate)
    except (OSError, ValueError) as error:
        token_for_redact = ""
        if isinstance(environment.get("CLOUDFLARE_API_TOKEN", ""), str):
            token_for_redact = environment.get("CLOUDFLARE_API_TOKEN", "").strip()
        print("error: %s" % redact(one_line(error), token_for_redact), file=sys.stderr)
        return 2
    token = environment.get("CLOUDFLARE_API_TOKEN", "")
    if not isinstance(token, str):
        token = ""
    token = token.strip()
    if not token:
        print("error: set CLOUDFLARE_API_TOKEN to a Cloudflare API token with Zone WAF Read", file=sys.stderr)
        return 2
    client = CloudflareClient(token, transport=transport, timeout=args.timeout)
    report = build_report(
        rules,
        zones,
        expected_custom,
        expected_rate,
        client,
        args.probe,
        args.timeout,
        transport,
        connect,
    )
    text = format_json(report) if args.json_output else format_text(report)
    print(redact(text, token), end="")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
