# Changelog

## [Unreleased]

- Added scripts/verify_deploy.py: a read-only check that each configured Cloudflare zone matches the rules generated from rules.json. It prints a pass or fail conditions table (JSON with --json) and exits non-zero on drift. Public probes are behind --probe. The API token is read from CLOUDFLARE_API_TOKEN and is not printed.
- Added AGENTS.md: deployment and audit playbook for AI agents and humans, stating that edge rules are an outer layer and listing the app-layer audit.
- README: added the effectiveness table, the "Beyond the Edge: App-Layer Hardening" section and a pointer to AGENTS.md.
- Operator checklist: added the fail-closed webhook secret check, disabling /openapi.json and schema docs, gating private and staging subdomains behind Access or VPN, and protecting public POST forms.

## 0.1.0 (2026-12-11)

Initial release candidate. Block and detect only.

- rules/rules.json as the single source of truth.
- scripts/generate.py with --check for drift detection. Outputs: Cloudflare custom rules and one rate limit rule (JSON and paste ready Markdown with an Access recipe), nginx (http and server context files), Caddy snippets, and Sigma rules (probe paths, scanner user agents, schema probes, canary paths, 404 burst, ordered wordlist walks).
- detector/scan_logs.py: stdlib only, alert only access log detector for Common and Combined Log Format, nginx JSON, Caddy JSON and Cloudflare Logpush.
- docs: ARTEX static analysis profile with evidence labels, limitations, one page operator checklist.
- unittest suite with synthetic benign and scanner-style fixtures.
- ARTEX is the first documented case.
- Validated with the real tools: nginx 1.31.11 (nginx -t, plus live block and rate limit checks), Caddy 2.11.9 (caddy validate and live checks, caddy fmt clean) and sigma-cli 4.1.2 (sigma check with no errors, and conversion to Splunk).
