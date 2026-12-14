# AGENTS.md: deployment and audit playbook

This file is for AI coding and operations agents (and for humans) that deploy or audit this kit on a real stack. Read it fully before changing any firewall, WAF, proxy or application setting.

## Read this first

Edge WAF rules stop stock and opportunistic scanners. They are an outer layer, not a substitute for app-layer hardening. A patient or customized attacker can change a User-Agent, slow down, or use a path that the rules allow. The fixes that actually remove the risk live in the application: webhook verification, schema exposure, access control on private hosts, login and form protection, and correct client IP handling.

Deploying the generated rules and stopping there is an incomplete job. Treat the app-layer audit below as part of the deployment, not as optional follow up.

## Ground rules

1. Only touch systems the owner controls or has authorized. Change only what the task allows.
2. Never print, log, echo or commit secrets: API keys, webhook signing secrets, tunnel tokens, passwords. Refer to them by variable name only. If you need to check whether a secret is set, check that it is non-empty, and do not show its value.
3. Back up every config before editing it (for example, copy the file with a dated suffix, or export the current WAF ruleset).
4. Do not overwrite existing WAF or rate-limit rules. Add to them, or ask the owner if a rule conflicts.
5. Do not push, deploy or apply blocking changes to production without the owner's go-ahead if the task did not already authorize it. Prepare the change and report it.
6. If a check cannot be done (no access to source, no dashboard access), say so plainly. Do not claim a gap is fixed because it was not inspected.
7. Keep this repository free of em dashes and non-ASCII punctuation in prose.

## Step 1: inspect the current state

Before adding anything:

- List the existing WAF custom rules, managed rules and rate limiting rules. Note which ones are already in use and what they match.
- Identify the plan tier and its quota. Cloudflare Free allows 5 custom rules and 1 rate limiting rule, and does not support regular expressions. This kit uses all five custom rule slots and the one rate limit rule, so a site that already has rules needs a merge plan, not a blind paste.
- Identify how traffic reaches the origin: direct, behind a CDN, or through a tunnel such as Cloudflare Tunnel. That decides which component sees the real client IP.
- List the hostnames and the application's real routes. Do not guess route names; read them from the app, the OpenAPI schema, or the owner's notes.
- Identify the legitimate non-browser clients: payment and source control webhooks, uptime monitors, update checkers, mobile apps, health probes. Record their paths and User-Agents.
- Put the owner's real hostnames into a private copy of rules/rules.json if needed. Do not commit real private hostnames or secrets to a public repository.

## Step 2: audit the origin app for gaps the edge cannot fix

Report each item as: OK, GAP (with file and line), or NOT CHECKED (with the reason).

### 2.1 Fail-closed webhook verification (empty signing secret)

Check every webhook handler (Stripe, GitHub, Slack, payment, chat and CI providers).

- The handler must verify the provider's signature over the raw request body with the endpoint secret.
- If the signing secret environment variable is empty or unset, the handler must fail closed: reject the request with HTTP 503 (or 500) and do not process it. It must never pass an empty string to the signature verifier, skip verification, or fall back to accepting the request. An empty key can make a forged signature verify.
- Look for patterns such as reading a secret and passing it straight to a verifier without testing it, a default of an empty string, or a branch that "skips verification in development" and is reachable in production.
- Test it safely: in a local or staging copy, unset the secret and send a request with a bad signature. Expect 503 or 500. Do not send forged events to production.

### 2.2 Disable public API schemas and debug endpoints in production

- Turn off /openapi.json, /docs, /redoc, Swagger UI, GraphQL introspection, and debug or metrics routes on public hosts, in the application itself. In FastAPI: `FastAPI(openapi_url=None, docs_url=None, redoc_url=None)`.
- An edge rule that blocks these paths is a second layer, not the fix. Confirm by requesting each path from outside and expecting 404 or 403.
- If a schema must stay public, say so and note that it publishes every route.

### 2.3 Gate private, staging and test subdomains

- Put internal, development, staging and test hosts behind Cloudflare Access, Tailscale or a VPN. Do not rely on the name being secret or on a WAF challenge alone.
- Hostnames appear in certificate transparency logs and archives, so obscurity does not hide them.
- Use Cloudflare Access with an email allowlist and one-time PIN. For non-browser clients use a service token. Recipe: [Cloudflare Access recipe](generated/cloudflare/waf-expressions.md).
- Check that the origin is not reachable directly, bypassing the gate.

### 2.4 Harden login and public POST forms

- CSRF protection is present on state changing requests, and it is enforced, not just rendered.
- Admin logins have account and IP lockouts or backoff after repeated failures, and a rate limit.
- Public POST forms (contact, signup, inquiry, apply) have Turnstile or another CAPTCHA, or at least a rate limit and a server side honeypot field.
- Challenges on requests made by JavaScript or native apps fail silently, so prefer an in-form CAPTCHA for public forms.

### 2.5 Verify real client IP plumbing

- The origin must trust CF-Connecting-IP (or X-Forwarded-For) only from the reverse proxy or loopback. If the origin is reachable directly, anyone can forge these headers.
- Confirm that rate limits and logs record real client IPs instead of 127.0.0.1 or proxy addresses. Generated snippets: [nginx](generated/nginx/agentic-scanner-defense.conf), [Caddy](generated/caddy/agentic-scanner-defense.caddy).
- If the logs only show 127.0.0.1, the detector and any rate limit keyed on the address will treat every visitor as one client.

### 2.6 Protect legitimate webhooks and monitors

- Make sure route allowlists and User-Agent rules do not block real webhook senders (for example `Stripe/1.0`) or health checks.
- Add the webhook path to the allowlist, and check the sender's User-Agent before enabling a blocking rule. A blocked webhook is a silent outage.
- Do not block generic clients such as curl, python-requests, Go-http-client or httpx outright.

## Step 3: deploy the generated rules

1. Regenerate from rules.json and confirm the output is current: `python3 scripts/generate.py --check`.
2. Cloudflare: create the five custom rules and one rate limit rule from [generated/cloudflare/waf-expressions.md](generated/cloudflare/waf-expressions.md), in order, without removing existing rules.
3. nginx or Caddy: include the generated snippets as the comments in each file describe. Validate with `nginx -t` or `caddy validate --config Caddyfile --adapter caddyfile` before reloading.
4. Start route allowlists and any rule that could break a real client in Managed Challenge or log-only mode. Read the events for a day, then switch to Block.
5. Keep a rollback path: know how to disable each rule and restore the backup.

## Step 4: verify after deploying

`python3 scripts/generate.py --check` only compares the committed files with rules.json. It does not see what the zone is running. After the rules are in place, compare the live zone:

```
python3 scripts/verify_deploy.py --zones /path/to/zones.json
python3 scripts/verify_deploy.py --zones /path/to/zones.json --json
python3 scripts/verify_deploy.py --zones /path/to/zones.json --probe
```

The verifier only sends GET requests. It does not create or change Cloudflare rules. The token comes from `CLOUDFLARE_API_TOKEN` (Zone WAF Read). `--probe` requests the public site and stays off unless you set it. Run probes only against systems you own or are authorized to test.

Then run these from a machine that is not on any allowlist:

```
curl -s -o /dev/null -w "%{http_code}\n" https://example.com/                  # expect 200
curl -s -o /dev/null -w "%{http_code}\n" https://example.com/.env               # expect 403 or 444, not 200
curl -s -o /dev/null -w "%{http_code}\n" https://example.com/.git/config       # expect 403 or 444, not 200
curl -s -o /dev/null -w "%{http_code}\n" -A "sqlmap/1.9" https://example.com/   # expect 403 or 444, not 200
curl -s -o /dev/null -w "%{http_code}\n" https://api.example.com/openapi.json  # expect 403 or 404
```

Then check the legitimate clients still work: send or replay a real webhook in a test mode if the provider allows it, and confirm uptime checks still pass. Confirm the logs show real client IPs.

## Step 5: report

Tell the owner, in plain language:

- What was deployed, and in which mode (challenge, log-only or block).
- The result of each app-layer check in step 2 (OK, GAP, NOT CHECKED), with the fix for each gap.
- Verification results from `scripts/verify_deploy.py` and the manual requests above.
- Anything that needs the owner's decision, such as a route that must stay public, or a plan quota that is already full.

Do not report a deployment as complete if app-layer gaps were found and not fixed or handed to the owner.

## Where to read more

- [README.md](README.md): what the kit is, effectiveness, and quick start.
- [docs/operator-checklist.md](docs/operator-checklist.md): the one page checklist.
- [docs/limitations.md](docs/limitations.md): false positives, evasion, and edge versus origin.
- [docs/artex-profile.md](docs/artex-profile.md): how the reference tool behaves, with evidence labels.
