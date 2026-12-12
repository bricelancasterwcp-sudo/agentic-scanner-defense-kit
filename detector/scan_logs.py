#!/usr/bin/env python3
"""Alert-only access log detector for agentic scanners and wordlist scans.

Reads web server access logs and reports clients that look like automated
scanners. It never blocks, bans, edits firewall rules or contacts anything. It
reads files and prints a report. Whatever you do with the report is up to you.

Supported input, detected per line:
  * Common Log Format and Combined Log Format (nginx, Apache, Caddy common).
    If the line ends with one extra quoted field that is an IP address, it is
    treated as the CF-Connecting-IP header (see the kit_detector log_format in
    generated/nginx/agentic-scanner-defense.conf).
  * JSON lines: nginx style JSON, Caddy JSON access logs and Cloudflare
    Logpush HTTP request logs. A CF-Connecting-IP header is used when present.

What it detects (thresholds come from rules/rules.json):
  scanner_user_agent    named scanning tools in the User-Agent (high)
  canary_path           hits on tripwire paths nobody should request (high)
  probe_path            secret, backup and CMS paths (medium, high when several
                        distinct ones are tried inside the probe window)
  not_found_burst       many 404 responses from one client (medium)
  wordlist_walk         the head of a known fuzzing wordlist requested in order (medium)
  request_burst         a request rate far above a normal page load (medium)
  schema_probe          requests for API schema and debug endpoints (low)

Standard library only. Python 3.8 or newer.
"""

import argparse
import bisect
import ipaddress
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote

DEFAULT_RULES = Path(__file__).resolve().parent.parent / "rules" / "rules.json"
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2}
MONTHS = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}

CLF_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<req>(?:[^"\\]|\\.)*)" (?P<status>\d{3}|-) (?P<size>\S+)'
    r'(?: "(?P<ref>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)"(?: "(?P<cf>(?:[^"\\]|\\.)*)")?)?\s*$'
)
CLF_TIME_RE = re.compile(r"^(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$")


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

class Entry(object):
    __slots__ = ("ts", "ip", "method", "path", "uri", "status", "ua")

    def __init__(self, ts, ip, method, path, uri, status, ua):
        self.ts = ts
        self.ip = ip
        self.method = method
        self.path = path
        self.uri = uri
        self.status = status
        self.ua = ua


def valid_ip(text):
    try:
        return str(ipaddress.ip_address(str(text).strip()))
    except ValueError:
        return None


def parse_clf_time(text):
    match = CLF_TIME_RE.match(text.strip())
    if not match:
        return None
    day, month, year, hour, minute, second, sign, off_h, off_m = match.groups()
    if month not in MONTHS:
        return None
    try:
        moment = datetime(int(year), MONTHS[month], int(day), int(hour), int(minute), int(second), tzinfo=timezone.utc)
    except ValueError:
        return None
    offset = (int(off_h) * 3600 + int(off_m) * 60) * (1 if sign == "+" else -1)
    return moment.timestamp() - offset


def parse_timestamp(value):
    """Turn a number, ISO 8601 text or CLF time into epoch seconds, or None."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
    else:
        text = str(value).strip()
        if not text:
            return None
        try:
            number = float(text)
        except ValueError:
            number = None
        if number is None:
            clf = parse_clf_time(text)
            if clf is not None:
                return clf
            iso = text[:-1] + "+00:00" if text.endswith("Z") else text
            try:
                moment = datetime.fromisoformat(iso)
            except ValueError:
                return None
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=timezone.utc)
            return moment.timestamp()
    if number > 1e17:
        return number / 1e9
    if number > 1e14:
        return number / 1e6
    if number > 1e11:
        return number / 1e3
    return number


def split_request(request):
    """Split 'GET /path?x=1 HTTP/1.1' into method, raw uri."""
    parts = request.split(" ")
    if len(parts) >= 2:
        return parts[0], parts[1]
    return "-", request


def split_uri(uri):
    path, _, _query = uri.partition("?")
    return path


def make_entry(ts, ip, method, uri, status, ua, cf_ip, use_cf):
    if ts is None:
        return None
    chosen = None
    if use_cf and cf_ip:
        chosen = valid_ip(cf_ip)
    if chosen is None:
        chosen = valid_ip(ip)
    if chosen is None:
        return None
    try:
        code = int(status)
    except (TypeError, ValueError):
        code = 0
    uri = uri or ""
    return Entry(ts, chosen, (method or "-").upper(), split_uri(uri), uri, code, ua or "")


def parse_clf_line(line, use_cf):
    match = CLF_RE.match(line)
    if not match:
        return None
    method, uri = split_request(match.group("req"))
    ua = match.group("ua") or ""
    return make_entry(
        parse_clf_time(match.group("time")),
        match.group("ip"),
        method,
        uri,
        match.group("status"),
        "" if ua == "-" else ua,
        match.group("cf"),
        use_cf,
    )


def first_present(obj, keys):
    for key in keys:
        if key in obj and obj[key] not in (None, ""):
            return obj[key]
    return None


def header_value(headers, name):
    """Case insensitive header lookup. Caddy stores values as lists."""
    if not isinstance(headers, dict):
        return None
    for key, value in headers.items():
        if str(key).lower() == name.lower():
            if isinstance(value, list):
                return value[0] if value else None
            return value
    return None


def parse_json_line(line, use_cf, cf_header):
    try:
        obj = json.loads(line)
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None
    request = obj.get("request") if isinstance(obj.get("request"), dict) else None
    if request is not None:
        # Caddy access log.
        headers = request.get("headers", {})
        ip = first_present(request, ["client_ip", "remote_ip"]) or ""
        ip = str(ip).split(":")[0] if str(ip).count(":") == 1 else ip
        return make_entry(
            parse_timestamp(first_present(obj, ["ts", "timestamp", "time"])),
            ip,
            request.get("method"),
            request.get("uri"),
            first_present(obj, ["status"]),
            header_value(headers, "User-Agent"),
            header_value(headers, cf_header),
            use_cf,
        )
    if "ClientIP" in obj or "ClientRequestPath" in obj:
        # Cloudflare Logpush HTTP requests.
        uri = obj.get("ClientRequestURI")
        if not uri:
            uri = obj.get("ClientRequestPath", "")
            query = obj.get("ClientRequestQuery")
            if query:
                uri += "?" + str(query).lstrip("?")
        return make_entry(
            parse_timestamp(first_present(obj, ["EdgeStartTimestamp", "EdgeRequestTimestamp"])),
            obj.get("ClientIP"),
            obj.get("ClientRequestMethod"),
            uri,
            first_present(obj, ["EdgeResponseStatus", "OriginResponseStatus"]),
            obj.get("ClientRequestUserAgent"),
            None,
            use_cf,
        )
    # Generic nginx or application JSON.
    uri = first_present(obj, ["request_uri", "uri", "path", "url"])
    method = first_present(obj, ["request_method", "method", "verb"])
    if uri is None and isinstance(obj.get("request"), str):
        method, uri = split_request(obj["request"])
    return make_entry(
        parse_timestamp(first_present(obj, ["time_iso8601", "time_local", "@timestamp", "timestamp", "time", "ts"])),
        first_present(obj, ["remote_addr", "client_ip", "clientip", "ip", "remote_ip"]),
        method,
        uri,
        first_present(obj, ["status", "response_status", "status_code"]),
        first_present(obj, ["http_user_agent", "user_agent", "useragent", "ua"]),
        first_present(obj, ["http_cf_connecting_ip", "cf_connecting_ip", "cf-connecting-ip"]),
        use_cf,
    )


def parse_line(line, use_cf=True, cf_header="CF-Connecting-IP"):
    line = line.strip()
    if not line:
        return None
    if line.startswith("{"):
        return parse_json_line(line, use_cf, cf_header)
    return parse_clf_line(line, use_cf)


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

class Ruleset(object):
    def __init__(self, rules):
        probe = rules["probe_paths"]
        self.probe_exact = set(p.lower() for p in probe["exact"])
        self.probe_prefixes = tuple(p.lower() for p in probe["prefixes"])
        self.path_contains = tuple(p.lower() for p in probe["path_contains"])
        self.uri_contains = tuple(p.lower() for p in probe["uri_contains"])
        self.schema_paths = set(p.lower() for p in rules["schema_debug_paths"])
        self.canary_paths = set(p.lower() for p in rules["canary_paths"])
        self.user_agents = [u.lower() for u in rules["scanner_user_agents"]]
        self.walks = []
        for walk in rules["wordlist_walks"]:
            index = {}
            for position, path in enumerate(walk["paths"]):
                index.setdefault(path.lower(), position)
            self.walks.append((walk["name"], index, int(walk["min_ordered_hits"]), float(walk["window_seconds"])))
        thresholds = rules["thresholds"]
        self.not_found = (int(thresholds["not_found_burst"]["count"]), float(thresholds["not_found_burst"]["window_seconds"]))
        self.probe_distinct = (int(thresholds["probe_distinct"]["count"]), float(thresholds["probe_distinct"]["window_seconds"]))
        self.request_burst = (int(thresholds["request_burst"]["count"]), float(thresholds["request_burst"]["window_seconds"]))

    def normalize(self, path):
        decoded = unquote(path).lower()
        if len(decoded) > 1:
            decoded = decoded.rstrip("/") or "/"
        return decoded

    def is_probe(self, path, uri):
        norm = self.normalize(path)
        if norm in self.probe_exact or norm.startswith(self.probe_prefixes):
            return True
        if any(needle in norm for needle in self.path_contains):
            return True
        raw = uri.lower()
        return any(needle in raw for needle in self.uri_contains)

    def scanner_tools(self, ua):
        lowered = ua.lower()
        return [tool for tool in self.user_agents if tool in lowered]


def load_ruleset(path):
    with open(path, encoding="utf-8") as handle:
        return Ruleset(json.load(handle))


# ---------------------------------------------------------------------------
# Detection helpers
# ---------------------------------------------------------------------------

def clean(text, limit=120):
    """Make log content safe to print: no control characters, bounded length."""
    text = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in str(text))
    return text if len(text) <= limit else text[: limit - 3] + "..."


def iso(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def max_in_window(times, window):
    """Largest number of sorted timestamps inside any window. Returns (count, start, end)."""
    best = (0, 0, 0)
    left = 0
    for right in range(len(times)):
        while times[right] - times[left] > window:
            left += 1
        count = right - left + 1
        if count > best[0]:
            best = (count, left, right)
    return best


def longest_increasing(sequence):
    tails = []
    for value in sequence:
        position = bisect.bisect_left(tails, value)
        if position == len(tails):
            tails.append(value)
        else:
            tails[position] = value
    return len(tails)


def find_walk(events, minimum, window):
    """events: time sorted list of (ts, wordlist_index). Returns (hits, first_ts, last_ts) or None."""
    for start in range(len(events)):
        end = start
        while end + 1 < len(events) and events[end + 1][0] - events[start][0] <= window:
            end += 1
        if end - start + 1 < minimum:
            continue
        hits = longest_increasing([position for _ts, position in events[start : end + 1]])
        if hits >= minimum:
            return hits, events[start][0], events[end][0]
    return None


class IpState(object):
    def __init__(self):
        self.entries = []
        self.ua_hits = []
        self.canary = []
        self.probe = []
        self.schema = []
        self.not_found = []
        self.walks = defaultdict(list)


def evidence(entries, limit):
    return [clean("%s %s %s" % (e.method, e.uri, e.status)) for e in entries[:limit]]


def analyze(entries, ruleset, allow_ips=(), allow_uas=(), max_evidence=5):
    networks = [ipaddress.ip_network(item, strict=False) for item in allow_ips]
    allow_uas = [item.lower() for item in allow_uas]
    states = defaultdict(IpState)
    total = 0

    for entry in entries:
        address = ipaddress.ip_address(entry.ip)
        if any(address in net for net in networks if net.version == address.version):
            continue
        if allow_uas and any(item in entry.ua.lower() for item in allow_uas):
            continue
        total += 1
        state = states[entry.ip]
        state.entries.append(entry)
        norm = ruleset.normalize(entry.path)
        tools = ruleset.scanner_tools(entry.ua)
        if tools:
            state.ua_hits.append((entry, tools))
        if norm in ruleset.canary_paths:
            state.canary.append(entry)
        if ruleset.is_probe(entry.path, entry.uri):
            state.probe.append(entry)
        if norm in ruleset.schema_paths:
            state.schema.append(entry)
        if entry.status == 404:
            state.not_found.append(entry)
        for name, index, _minimum, _window in ruleset.walks:
            if norm in index:
                state.walks[name].append((entry.ts, index[norm], entry))

    alerts = []

    def add(kind, severity, ip, hits, detail):
        hits = sorted(hits, key=lambda e: e.ts)
        alerts.append({
            "type": kind,
            "severity": severity,
            "ip": ip,
            "count": len(hits),
            "first_seen": iso(hits[0].ts),
            "last_seen": iso(hits[-1].ts),
            "detail": detail,
            "evidence": evidence(hits, max_evidence),
        })

    for ip, state in states.items():
        if state.ua_hits:
            tools = sorted(set(tool for _e, found in state.ua_hits for tool in found))
            add("scanner_user_agent", "high", ip, [e for e, _t in state.ua_hits], {"tools": tools})

        if state.canary:
            paths = sorted(set(ruleset.normalize(e.path) for e in state.canary))
            add("canary_path", "high", ip, state.canary, {"paths": paths})

        if state.probe:
            probe = sorted(state.probe, key=lambda e: e.ts)
            distinct_needed, window = ruleset.probe_distinct
            severity = "medium"
            for start in range(len(probe)):
                seen = set()
                for entry in probe[start:]:
                    if entry.ts - probe[start].ts > window:
                        break
                    seen.add(ruleset.normalize(entry.path))
                if len(seen) >= distinct_needed:
                    severity = "high"
                    break
            paths = sorted(set(ruleset.normalize(e.path) for e in probe))
            served = sorted(set(ruleset.normalize(e.path) for e in probe if 200 <= e.status < 300))
            add("probe_path", severity, ip, probe, {"paths": paths[:20], "distinct_paths": len(paths), "served_2xx": served[:20]})

        count_needed, window = ruleset.not_found
        if len(state.not_found) >= count_needed:
            missing = sorted(state.not_found, key=lambda e: e.ts)
            best, left, right = max_in_window([e.ts for e in missing], window)
            if best >= count_needed:
                add("not_found_burst", "medium", ip, missing[left : right + 1], {"max_404s_in_window": best, "window_seconds": int(window)})

        for name, _index, minimum, window in ruleset.walks:
            events = sorted(state.walks.get(name, []), key=lambda item: item[0])
            found = find_walk([(ts, position) for ts, position, _e in events], minimum, window) if len(events) >= minimum else None
            if found:
                hits, first_ts, last_ts = found
                walk_entries = [e for ts, _p, e in events if first_ts <= ts <= last_ts]
                add("wordlist_walk", "medium", ip, walk_entries, {"walk": name, "ordered_hits": hits, "window_seconds": int(window)})

        count_needed, window = ruleset.request_burst
        if len(state.entries) >= count_needed:
            ordered = sorted(state.entries, key=lambda e: e.ts)
            best, left, right = max_in_window([e.ts for e in ordered], window)
            if best >= count_needed:
                burst_entries = ordered[left : right + 1]
                add("request_burst", "medium", ip, burst_entries, {"max_requests_in_window": best, "window_seconds": int(window)})

        if state.schema:
            paths = sorted(set(ruleset.normalize(e.path) for e in state.schema))
            add("schema_probe", "low", ip, state.schema, {"paths": paths})

    alerts.sort(key=lambda a: (-SEVERITY_RANK[a["severity"]], a["ip"], a["type"], a["first_seen"]))
    return alerts, total, len(states)


# ---------------------------------------------------------------------------
# Input and output
# ---------------------------------------------------------------------------

def read_entries(paths, use_cf, cf_header):
    entries = []
    stats = {"lines": 0, "parsed": 0, "skipped": 0, "files": 0}
    for name in paths:
        handle = sys.stdin if name == "-" else open(name, encoding="utf-8", errors="replace")
        stats["files"] += 1
        try:
            for line in handle:
                if not line.strip():
                    continue
                stats["lines"] += 1
                entry = parse_line(line, use_cf, cf_header)
                if entry is None:
                    stats["skipped"] += 1
                else:
                    stats["parsed"] += 1
                    entries.append(entry)
        finally:
            if handle is not sys.stdin:
                handle.close()
    return entries, stats


def render_text(report):
    summary = report["summary"]
    counts = summary["alerts_by_severity"]
    lines = []
    lines.append("agentic-scanner-defense-kit log detector (alert only)")
    lines.append("Read %d lines from %d file(s): %d parsed, %d skipped. %d clients seen." % (
        summary["lines"], summary["files"], summary["parsed"], summary["skipped"], summary["clients"]))
    lines.append("Alerts: %d (high %d, medium %d, low %d)" % (
        summary["alerts"], counts["high"], counts["medium"], counts["low"]))
    if not report["alerts"]:
        lines.append("")
        lines.append("Nothing to report.")
    for alert in report["alerts"]:
        lines.append("")
        lines.append("[%s] %s  %s  %d request(s)  %s to %s" % (
            alert["severity"].upper(), alert["type"], alert["ip"], alert["count"], alert["first_seen"], alert["last_seen"]))
        for key in sorted(alert["detail"]):
            value = alert["detail"][key]
            if isinstance(value, list):
                value = ", ".join(str(v) for v in value) or "none"
            lines.append("    %s: %s" % (key, value))
        for item in alert["evidence"]:
            lines.append("    seen: %s" % item)
    lines.append("")
    lines.append("This tool only reports. It never blocks or bans anything. Review before acting.")
    lines.append("Only trust the client IP if your origin is reachable solely through your proxy or tunnel.")
    return "\n".join(lines) + "\n"


def build_report(entries, stats, ruleset, allow_ips, allow_uas, min_severity, max_evidence):
    alerts, kept, clients = analyze(entries, ruleset, allow_ips, allow_uas, max_evidence)
    alerts = [a for a in alerts if SEVERITY_RANK[a["severity"]] >= SEVERITY_RANK[min_severity]]
    by_severity = {"high": 0, "medium": 0, "low": 0}
    for alert in alerts:
        by_severity[alert["severity"]] += 1
    summary = dict(stats)
    summary.update({"clients": clients, "requests_analyzed": kept, "alerts": len(alerts), "alerts_by_severity": by_severity})
    return {"summary": summary, "alerts": alerts}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Alert-only access log detector for agentic scanners. It never blocks anything.")
    parser.add_argument("logs", nargs="+", help="log files to read, or - for standard input")
    parser.add_argument("--rules", default=str(DEFAULT_RULES), help="path to rules.json")
    parser.add_argument("--format", choices=["text", "json"], default="text", help="output format")
    parser.add_argument("--min-severity", choices=["low", "medium", "high"], default="low", help="hide alerts below this level")
    parser.add_argument("--allow-ip", action="append", default=[], metavar="CIDR", help="ignore this IP or network (repeatable), for example your own monitors")
    parser.add_argument("--allow-ua", action="append", default=[], metavar="TEXT", help="ignore requests whose User-Agent contains this text (repeatable)")
    parser.add_argument("--ignore-cf-header", action="store_true", help="do not use CF-Connecting-IP, use the connecting address only (for origins that are reachable directly)")
    parser.add_argument("--max-evidence", type=int, default=5, help="evidence lines per alert")
    parser.add_argument("--fail-on", choices=["low", "medium", "high"], default=None, help="exit with status 1 if an alert at this level or higher exists (for cron and CI)")
    args = parser.parse_args(argv)

    try:
        ruleset = load_ruleset(args.rules)
        for item in args.allow_ip:
            ipaddress.ip_network(item, strict=False)
        entries, stats = read_entries(args.logs, not args.ignore_cf_header, "CF-Connecting-IP")
    except (OSError, ValueError, KeyError) as error:
        print("error: %s" % error, file=sys.stderr)
        return 2

    report = build_report(entries, stats, ruleset, args.allow_ip, args.allow_ua, args.min_severity, args.max_evidence)
    if args.format == "json":
        sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    else:
        sys.stdout.write(render_text(report))

    if args.fail_on:
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK[a["severity"]] >= threshold for a in report["alerts"]):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
