# Operator checklist

One page, in priority order. The application side items matter more than any generated rule. Work top to bottom, and stop when you run out of time. Tiers are rough time budgets.

## 15 minutes

1. **Close API schemas.** Disable `/openapi.json` and the other public schema and docs pages (`/docs`, `/redoc`, Swagger UI, GraphQL introspection) in production, and debug or metrics routes. In FastAPI: `FastAPI(openapi_url=None, docs_url=None, redoc_url=None)`. In Express, Rails and others, remove or protect Swagger, GraphQL playgrounds and `/metrics` and `/debug` routes. An agent that fetches your schema gets a free map of every route.
2. **Gate private, staging and test hosts.** Anything meant for a handful of people (a test server, a staging site, an admin panel) goes behind Cloudflare Access with an email allowlist, or behind Tailscale or a VPN. Do not rely on the name being secret or on a WAF challenge alone. Recipe: [Cloudflare Access recipe](../generated/cloudflare/waf-expressions.md). Until Access is live, use the interim challenge rule from the same file.
3. **Turn on the free switches.** Bot Fight Mode, Browser Integrity Check, Security Level Medium or higher, the free managed ruleset, Always Use HTTPS, minimum TLS 1.2.
4. **Paste the five custom rules and the rate limit rule** from [generated/cloudflare/waf-expressions.md](../generated/cloudflare/waf-expressions.md). Start the allowlist rule as Managed Challenge. Before you block anything, check your own clients (payment webhooks, uptime monitors, update checkers, mobile apps) in Security Events so you do not lock them out.

## 1 hour

5. **Verify webhook signatures, and fail closed.** Every payment or integration webhook must verify the provider's signature against the raw request body with your endpoint secret, and reject failures with a short fixed error. Never trust a payload because the URL is hard to guess.
   - **Empty signing secret check:** if the signing secret environment variable is empty or unset, the handler must fail closed (HTTP 503 or 500) and must never pass an empty string (`""`) to the signature verifier. Test it in a local or staging copy by unsetting the secret and sending a request with a bad signature.
6. **Lock down file downloads.** For a route like `/download/{filename}`, resolve the name against one fixed directory, reject path separators, `..` and symlinks, and return the same 404 for "missing" and "not allowed".
7. **Make order and account lookups unguessable.** Identifiers in URLs (`/order/{id}`) must be random, long and checked against the logged in or paying user. Return only what that user needs.
8. **Quiet errors.** Unhandled errors return a plain 500 with no stack trace. Debug mode is off in production. 404 bodies do not name your framework.
9. **Protect logins and public POST forms.** Check CSRF protection on state changing requests. Add Turnstile (or another CAPTCHA) or rate limiting to public POST forms such as contact, signup and inquiry forms. Rate limit the login path, and lock an account and an IP after about 5 failures. Keep the admin login on a path that is not in a wordlist.
10. **Keep secrets out of the web root.** No `.git`, `.env`, backups, SQLite files or exports under the directory you serve.

## 1 day

11. **Log the real client IP.** Behind Cloudflare or a tunnel, your origin sees 127.0.0.1 or Cloudflare addresses. Log the CF-Connecting-IP header (nginx: use the generated `set_real_ip_from` block and `kit_detector` log format; Caddy: `client_ip_headers`). Only trust the header from your own proxy, and make sure the origin is not reachable directly.
12. **Keep 14 days of access logs** and run [detector/scan_logs.py](../detector/scan_logs.py) once a day. Read high and medium alerts. Add `--allow-ip` and `--allow-ua` for your own monitors.
13. **Add canaries.** Pick two or three paths that no page links to and no real user requests, put them in `canary_paths` in [rules/rules.json](../rules/rules.json), regenerate, and treat any hit as a high signal. They only work if they are not linked anywhere.
14. **Review Security Events weekly.** Look at the top blocked paths and source networks. Tune the lists, and move challenge rules to block once the false positives are gone.
15. **Rotate anything you pasted into a terminal or a screenshot.** Tunnel tokens on a command line show up in the process list for every local user. Prefer an environment variable or a service file with tight permissions.

## AI agents

If an AI agent deploys this kit, have it follow [AGENTS.md](../AGENTS.md), which includes the audit above.

## Quick self test

From a machine that is not on your allowlist, against your own site only:

```
curl -s -o /dev/null -w "%{http_code}\n" https://example.com/.env             # expect 403 or a challenge, not 200
curl -s -o /dev/null -w "%{http_code}\n" https://api.example.com/openapi.json # expect 403 or 404
curl -s -o /dev/null -w "%{http_code}\n" -A "sqlmap/1.9" https://example.com/ # expect 403
curl -s -o /dev/null -w "%{http_code}\n" https://example.com/                 # expect 200
```

Only test systems you own or are authorized to test.

To compare the deployed Cloudflare rules with rules.json, use [scripts/verify_deploy.py](../scripts/verify_deploy.py). It only reads the zone. Add `--probe` to run the same kind of public requests as the curls above. Token permissions and the zones file are in the README section "Check a live Cloudflare zone".

## What this checklist does not fix

A patient attacker with a normal browser User-Agent, a slow request rate and a bug in one of your real routes. Edge rules raise the cost and stall unattended runs. Only fixing the bug fixes the bug. See [limitations](limitations.md).
