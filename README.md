# agentic-scanner-defense-kit

A small, boring, copy-paste kit that helps a small site owner make automated AI pentest agents (and ordinary wordlist scanners) waste their time or give up, and helps you notice when you were probed.

Defense only. Block and detect. Nothing in this repository runs an attack tool, bundles exploit code, or "hacks back".

**Deploying with an AI agent? Read [AGENTS.md](AGENTS.md) first.**

ARTEX, an open-source LLM driven pentest framework, is the first documented case (see [docs/artex-profile.md](docs/artex-profile.md)). The controls are not specific to it. They work against any scanner that walks wordlists, fetches API schemas and probes for secret files.

## What to expect (read this first)

What the kit does:

- Cuts default speed scans and wordlist brute forcing.
- Blocks the obvious probe paths and named scanner tools at the edge or the web server.
- Gives you a short list of alerts you can actually read.
- Gives you a one page checklist for the application side fixes, which matter more than any rule here.

What it does not do:

- It will not stop a patient human, or an agent run in a quiet, low rate profile with a browser User-Agent and rotating residential IPs.
- User-Agent and path rules are easy to evade. An attacker changes one string.
- Detection is statistical. One noisy IP is easy to spot, a slow distributed scan is not.
- It does not fix vulnerabilities. Disabling API schemas, verifying webhook signatures and sanitizing file names is the real fix.
- It never bans anyone automatically, and it contains no hack back code. See [docs/limitations.md](docs/limitations.md) for the honest details, including false positives.

## Effectiveness and app-layer hardening (read this too)

| Attacker | What to expect from the edge rules and detector |
|---|---|
| Stock and commodity scanners (default ffuf, nuclei, sqlmap runs, default ARTEX style agents that announce themselves or walk known wordlists) | High. Probe paths and named tools are blocked, default speed runs are slowed by the rate limit, and the patterns are easy to see in logs. |
| Agents that give up on WAF blocks or stop at a CAPTCHA | High for unattended runs. A block or challenge tends to stall them. |
| Slow, customized attackers (browser User-Agent, quiet request rate, rotating IPs, custom wordlists, only known routes) | Partial. They can pass the edge rules. Edge rules raise cost and stall unattended runs, they are not a guarantee. |
| An attacker exploiting a bug in one of your real routes | Not covered by edge rules. Only fixing the bug fixes it. |

See [docs/limitations.md](docs/limitations.md) for the honest details.

### Beyond the Edge: App-Layer Hardening

Edge WAF rules are an outer layer, not a substitute for app-layer hardening. Do these in the application as well:

1. **Fail-closed webhooks.** Every webhook handler (Stripe, GitHub, Slack and others) verifies the provider's signature, and rejects the request with HTTP 503 or 500 if its signing secret is empty or unset. It must never pass an empty string to the signature verifier.
2. **No public schemas or debug endpoints in production.** Turn off `/openapi.json`, `/docs`, `/redoc`, Swagger UI, GraphQL introspection, and debug or metrics routes on public hosts.
3. **Gate private, staging and test subdomains.** Put them behind Cloudflare Access, Tailscale or a VPN. A hidden name or a WAF challenge is not enough.
4. **Protect logins and public POST forms.** Check CSRF protection, account and IP lockouts on admin logins, and Turnstile, CAPTCHA or rate limiting on public forms such as contact and signup.
5. **Real client IP plumbing.** The origin trusts `CF-Connecting-IP` or `X-Forwarded-For` only from the reverse proxy or loopback, so logs and rate limits record real client IPs instead of `127.0.0.1`.
6. **Do not block your own clients.** Make sure route allowlists and User-Agent rules do not block real webhook senders (for example `Stripe/1.0`) or health checks.

**Using an AI agent to set this up?** Point it at [AGENTS.md](AGENTS.md). It holds the deployment and audit playbook, including these checks, so the agent does not stop at the edge rules.

## Quick start (about 10 minutes)

1. Open [rules/rules.json](rules/rules.json) and replace the example hosts (example.com) and the example API routes in the `site` section with your own.
2. Regenerate everything:

```
python3 scripts/generate.py
```

3. Apply the output that matches your stack:

| You use | Start here |
|---|---|
| Cloudflare (free plan is enough) | [generated/cloudflare/waf-expressions.md](generated/cloudflare/waf-expressions.md), or the API payloads in [generated/cloudflare/custom-rules.json](generated/cloudflare/custom-rules.json) |
| Cloudflare Tunnel in front of a private test server | The Access recipe at the end of [generated/cloudflare/waf-expressions.md](generated/cloudflare/waf-expressions.md) |
| nginx | [generated/nginx/agentic-scanner-defense.conf](generated/nginx/agentic-scanner-defense.conf) (http context) and [generated/nginx/agentic-scanner-defense-server.conf](generated/nginx/agentic-scanner-defense-server.conf) (server context) |
| Caddy | [generated/caddy/agentic-scanner-defense.caddy](generated/caddy/agentic-scanner-defense.caddy) |
| A SIEM that reads Sigma | [generated/sigma/](generated/sigma/) |
| Plain log files and no SIEM | [detector/scan_logs.py](detector/scan_logs.py), see below |

4. Walk through [docs/operator-checklist.md](docs/operator-checklist.md). It is one page, and the application side items there (schema, webhooks, downloads, login) matter more than the generated rules.
5. After the rules are on Cloudflare, check the live zone. See [Check a live Cloudflare zone](#check-a-live-cloudflare-zone).

Start new blocking rules as a Managed Challenge or in a test environment, read what they catch for a day, then switch them to Block.

## Repository layout

```
rules/rules.json          single source of truth for every rule and threshold
rules/zones.example.json  example zones file for the deployment verifier
scripts/generate.py       turns rules.json into all formats (stdlib only), with --check for CI
scripts/verify_deploy.py  read-only comparison of live Cloudflare zones to rules.json
generated/                the output, committed so you can copy it without running anything
  cloudflare/             custom-rules.json (API payload), waf-expressions.md (paste and Access recipe)
  nginx/                  http context file and server context file
  caddy/                  snippets for site blocks
  sigma/                  Sigma rules: probe paths, user agents, schema, canaries, 404 burst, wordlist walks
detector/scan_logs.py     alert-only access log detector (stdlib only)
docs/                     ARTEX profile, limitations, operator checklist
tests/                    unittest suite and synthetic log fixtures
```

## How generation works

Everything is generated from [rules/rules.json](rules/rules.json), so the Cloudflare expressions, nginx maps, Caddy matchers, Sigma rules and the detector can never drift apart.

| Section in rules.json | What it controls |
|---|---|
| `site` | Your hosts, API hosts, private hosts and the routes your API really serves. Examples only. |
| `probe_paths` | Secret, backup and CMS paths (exact, prefix and substring matches). |
| `schema_debug_paths` and `allowed_methods` | API schema and debug endpoints, and the methods you allow. |
| `scanner_user_agents` | Named scanning tools, matched as case insensitive substrings. |
| `canary_paths` | Tripwire paths nobody should request. Replace them with your own. |
| `wordlist_walks` | The head of known fuzzing wordlists, in file order, for ordered walk detection. |
| `thresholds` and `rate_limit` | 404 burst, probe window, request burst and the edge rate limit. |
| `real_ip` | Which proxies you trust to tell you the real client IP. |

The generator is deterministic and has no timestamps, so this works in CI:

```
python3 scripts/generate.py --check
```

It exits 1 and lists what differs if the committed output no longer matches rules.json. To keep your own private copy of the rules, use `--rules your-rules.json --out your-output-dir`.

## Check a live Cloudflare zone

`generate.py --check` only compares the files in `generated/` with `rules.json`. It cannot tell you whether a zone is running those rules. [scripts/verify_deploy.py](scripts/verify_deploy.py) does that check. It rebuilds the expected custom rules and the rate limit rule from `rules.json`, reads each zone's live entrypoint rulesets, and prints a pass or fail table. The conditions table (TYPE, STATUS, DETAIL) follows the predict-then-compare status pattern used by [shirudo](https://github.com/shirudo-dev/shirudo). This script does not include shirudo code. The result is a check of your Cloudflare account, plus any probes you opt into. It is not evidence you can hand to a third party.

The command is read only. Every request it sends is a GET. It does not create, update, or delete Cloudflare rules. Probes stay off unless you pass `--probe`.

Create an API token under My Profile, API Tokens. Grant **Zone WAF Read**, and include only the zones you want to check. Zone WAF Read covers both entrypoints the script reads:

- `GET /zones/{zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint`
- `GET /zones/{zone_id}/rulesets/phases/http_ratelimit/entrypoint`

Do not grant Zone WAF Write. The script reads the token from the environment variable `CLOUDFLARE_API_TOKEN` and does not take it as an argument, so the value is not a command flag. The token is never printed. Requests go only to `api.cloudflare.com`.

Copy [rules/zones.example.json](rules/zones.example.json) to `zones.local.json` (that name is gitignored), and replace the example zone id. Use your real rules file when the zone was built from your own hosts. The example `rules.json` in this repository uses `example.com`.

```
export CLOUDFLARE_API_TOKEN=...
python3 scripts/verify_deploy.py --zones zones.local.json
python3 scripts/verify_deploy.py --zones zones.local.json --json
python3 scripts/verify_deploy.py --rules /path/to/your-rules.json --zones zones.local.json --probe
```

Exit 0 when every condition passes. Exit 1 when any condition fails (drift, a failed probe, or a Cloudflare error). Exit 2 when the token, the rules file, or the zones file cannot be used. A non-zero exit is what a cron job or a CI job should look for.

| TYPE | Pass means |
|---|---|
| `custom_rules` | Every generated custom rule is present, enabled, and in the generated order. Extra rules may sit between them. Expressions match after whitespace runs are collapsed to a single space. |
| `actions` | Each matched rule uses the generated action (`block` or `managed_challenge`), or the action you set for that rule ref under `actions` in the zones file. |
| `rate_limit` | A rate limit rule matches the generated expression, action, request count, period, and mitigation time, and its characteristics include `ip.src`. |
| `extra_rules` | Rules that are not part of the kit are listed. Each `keep_rules` entry must match one of them by description. Other extras are listed and do not fail the check unless `fail_on_extra` is true. |
| `probe_root` | With `--probe`, the public URL returns 200. |
| `probe_path` | With `--probe`, the first path in `probe_paths.exact` (`/.env` in the example rules) returns 403 or 444, or the connection is closed. |
| `probe_scanner_ua` | With `--probe`, the public URL with a known scanner User-Agent (the first `scanner_user_agents` entry plus `/1.9`, `sqlmap/1.9` for the example rules) returns 403 or 444, or the connection is closed. |
| `probe_origin` | With `--probe` and an `origin` of `host:port`, a TCP connection to that address does not succeed. |

`--probe` sends a few GET requests to the public URL in the zones file and, when `origin` is set, one TCP connection attempt. Run it only against systems you own or are authorized to test. Probe requests do not send the API token.

| Field | Meaning |
|---|---|
| `id` | Zone id, 32 hex characters, from the zone overview page. |
| `name` | Label in the table. Optional. |
| `keep_rules` | Description substrings for rules you keep on purpose, such as a country block. |
| `fail_on_extra` | When true, an extra rule that matches no `keep_rules` entry fails the zone. Default false, because rules you already had should stay in place. |
| `actions` | Optional map of rule ref to the action on the zone, when you intentionally differ from the generated action. Example: `"kit_route_allowlist": "block"` after you promote that rule from Managed Challenge to Block. |
| `probe_url` | Public base URL, for example `https://example.com`. Required for `--probe` unless `skip_probes` is true. |
| `origin` | `host:port` of the origin. Used only to check that this machine cannot open a TCP connection to it. |
| `skip_probes` | When true, `--probe` skips this zone. |

Sample table when the live zone matches `rules.json` and also keeps a country block:

```
rules 0.1.0

zone example.com (00000000000000000000000000000000)
Conditions
TYPE          STATUS  DETAIL
custom_rules  Pass    5 kit rules present, in order
actions       Pass    kit order: block, block, block, managed_challenge, managed_challenge
rate_limit    Pass    100 requests per 10 seconds, block for 10 seconds, counting by cf.colo.id, ip.src
extra_rules   Pass    kept: Country block [block, custom]

ok: 1 zone
```

## The log detector

`detector/scan_logs.py` reads access logs and prints a report. It has no dependencies and only reads files. It does not block, ban, write deny lists or contact anything. What you do with the report is up to you.

```
python3 detector/scan_logs.py /var/log/nginx/access.log
python3 detector/scan_logs.py --format json --min-severity medium access.log > report.json
python3 detector/scan_logs.py --allow-ip 203.0.113.10 --allow-ua UptimeRobot access.log
python3 detector/scan_logs.py --fail-on high access.log   # exit 1 if a high alert exists, for cron
```

Supported input (detected per line): Common and Combined Log Format, nginx style JSON, Caddy JSON access logs, and Cloudflare Logpush HTTP request logs. If the real client IP arrives in a CF-Connecting-IP header, the detector uses it when the log carries it. For nginx, the generated `kit_detector` log format appends that header as a final quoted field. Only trust that header if your origin is reachable solely through Cloudflare or your tunnel, otherwise anyone can forge it (use `--ignore-cf-header` in that case).

| Alert | Severity | Meaning |
|---|---|---|
| `scanner_user_agent` | high | A named scanner tool in the User-Agent. |
| `canary_path` | high | A request for a tripwire path nobody links to. |
| `probe_path` | medium, high | A secret or CMS path. High when several distinct ones are tried within 5 minutes. |
| `not_found_burst` | medium | 20 or more 404 responses to one client within 60 seconds. |
| `wordlist_walk` | medium | 6 or more entries of a known wordlist head requested in order within 60 seconds. Tolerates small reordering. |
| `request_burst` | medium | 100 or more requests from one client within 10 seconds. |
| `schema_probe` | low | A request for an API schema or debug endpoint. |

Thresholds come from `rules.json`. Run it from cron once a day and read the high and medium alerts. Treat the low ones as a weekly summary.

## Validation

The generated files were checked with the real tools: nginx 1.31.11 (`nginx -t`, then live requests for blocking, real IP and rate limiting), Caddy 2.11.9 (`caddy validate`, `caddy fmt` and live requests) and sigma-cli 4.1.2 (`sigma check` with no errors, plus conversion to Splunk). Re-run those against your own versions before you deploy.

## Tests

```
python3 scripts/generate.py --check
python3 -m unittest discover -s tests -v
```

The suite checks that generation is deterministic, that `--check` catches drift, that the Cloudflare, nginx, Caddy and Sigma output is well formed and agrees across formats, that the detector stays quiet on benign traffic and fires on simulated scanner traffic, and that the deployment verifier matches recorded Cloudflare responses without calling the network. The fixtures in [tests/fixtures/](tests/fixtures/) are synthetic. They use only documentation IP ranges and example hosts.

Requirements: Python 3.8 or newer for the generator and the detector, nothing else. The test suite needs Python 3.10 or newer. PyYAML is used by one optional test if it is installed.

## Scope

In scope for v0.1: edge and web server rules, Sigma rules, an alert-only detector, an operator checklist, and documentation of how one tool (ARTEX) behaves, with evidence labels that separate what was read in source from what is inferred.

Out of scope on purpose:

- Running or bundling ARTEX or any scanner, or pulling its container images.
- Exploit code, prompt injection meant to cause code execution on a scanner's machine, or any hack back. It is legally risky, it can hit innocent researchers or compromised third parties, and it is not needed.
- Automatic banning, for example on a User-Agent alone.
- Tarpits and fake vulnerabilities (maybe later, after a legal and abuse review).

## Reporting false positives and evasions

Open an issue with the log line (remove anything private) and which rule fired or missed. Rule changes go through `rules/rules.json`, and then you regenerate.

## License

Apache License 2.0. See [LICENSE](LICENSE).
