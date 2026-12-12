# ARTEX profile (static analysis)

This is a defensive profile of ARTEX, an open-source, LLM driven penetration testing framework that is now being misused against sites it was not authorized to test. It exists so that defenders can recognize its traffic and decide which controls are worth deploying.

## How this was produced

- Method: static reading of public source code and documentation only. Nothing was built, run or pulled as a container image, and nothing was executed against any target.
- Sources: a shallow clone of a community fork (BaaRai/ARTEX, commit ba0b0fea90ea88520457502262c5c7a329c9fea0) and a second fork for comparison (Hinln/ARTEX, v0.3.15, commit f3e3f54b), read with hooks disabled. The original upstream repository was taken down in October 2026, so no single maintainer is authoritative. Forks differ.
- File paths below are relative to the BaaRai/ARTEX clone.
- Do not run, build or install ARTEX or its forks on a machine you care about to "see how it works". Reported supply chain problems with forks are listed at the end.

## Evidence labels

Every claim carries one label. Treat them differently.

| Label | Meaning | How much to trust it |
|---|---|---|
| [REPO] | Read directly in the source or docs, with a file path | High for that commit. Forks and later versions may differ |
| [EXTERNAL] | From a public write up, not from the repository | Medium. Not reproduced here |
| [INFERRED] | Follows from how a well known tool or library behaves, or from the code structure, but was not verified | Hypothesis. Do not build a hard block on it |
| [NOT VERIFIED] | Needs a lab packet capture before anyone should claim it | Unknown |

## What ARTEX is

[REPO] ARTEX is written in Go. A planner agent creates intents, worker agents carry out each intent with a shell and tools, and a reporter writes findings (agent/planner.go, agent/worker.go, agent/promptcatalog.go). There is no human between steps. The traffic you see is therefore a mix of ordinary off-the-shelf scanners plus one-off scripts written by the model and steered by what each response says.

## Tools it drives

[REPO] Two images exist, and the tool set depends on the deployment mode.

Full panel image (Dockerfile):

- Pinned scanners: nuclei, httpx, subfinder, katana, ffuf, dalfox, sqlmap, with a baked nuclei template set (updates disabled).
- Packages: nmap, hydra, john, ncrack, hashcat, ssh-audit, python scapy and impacket, curl and others.
- bbot for reconnaissance, with Chromium based modules.
- Playwright with Chromium, and Python helper libraries (requests, beautifulsoup4, lxml) for scripts the agent writes.

Per task worker image (Dockerfile.worker, the default when sandboxing is required):

- A slim set: bash, curl, dig, git, netcat, nmap, ssh client, python3, tmux, and ffuf with the bundled wordlists.
- `nmap` on the PATH is replaced by ARTEX's own TCP connect scanner (cmd/artex-nmap/main.go). It refuses raw SYN, UDP and ICMP scans, makes at most 1024 connections per run, 16 in flight, scans the top 1000 ports by default, with a 10 second probe timeout. A sandboxed ARTEX port scan therefore looks like plain TCP connects, never SYN scans.
- All sandbox traffic leaves through a task egress proxy that enforces scope (sandbox/proxy.go).

[REPO] The agent loads playbooks ("skills") for API recon, API security testing, bbot recon, nuclei scans, Playwright and others.

## Workflow, in order

1. **Passive recon (invisible to you).** [REPO] bbot "passive mode" queries certificate transparency, web archives, passive DNS and similar sources without contacting the target (skills/bbot-recon/SKILL.md). Hostnames can be found from certificate logs and archives without a request to you. A wildcard certificate hides names from those logs, and the methodology doc falls back to a DNS wordlist sweep (docs/external-surface-methodology.md).
2. **Active safe recon.** [REPO] httpx fingerprinting, katana crawling, and bbot modules that request robots.txt, security.txt, OAuth and GraphQL introspection endpoints, take screenshots and check for known vulnerable libraries.
3. **Front end API harvest.** [REPO] It downloads your JavaScript bundles and extracts API paths with regular expressions (skills/api-recon/scripts/harvest_static.py), spiders multi page sites (default delay 0.1 seconds, depth 4), and drives headless Chromium through Puppeteer with certificate errors ignored, stubbing client side login gates so the app renders its post login routes (skills/api-recon/scripts/runtime_harvest.js).
4. **Route discovery with ffuf.** [REPO] The worker prompt requires the agent to run the bundled api wordlist and cover nested paths, parameters, a method matrix and static docs and JavaScript before it may call a route space exhausted (agent/worker.go, "Route discovery completeness").
5. **Template sweeps.** [REPO] nuclei with a "safe baseline" of severity critical, high and medium, excluding dos, intrusive and brute-force tags, at 50 requests per second (skills/nuclei-scan/reference.md). The tool default is 150 requests per second unless the agent sets it (skills/nuclei-scan/SKILL.md).
6. **Exploitation attempts.** [REPO] sqlmap, dalfox, hydra, JWT tests (alg none, kid tricks), redirect_uri changes, IDOR and mass assignment, method swaps, GraphQL introspection and alias abuse, header spoofing (X-Forwarded-For, X-Real-IP) and path case variants (/api, /Api, /API) against rate limiters (skills/api-security/SKILL.md).

## What it probes by path

[REPO] Bundled wordlists, which are the source of the kit's probe paths, canaries and ordered walks:

- wordlists/common.txt (391 lines). It starts with: admin, administrator, login, logon, signin, signup, register, auth, oauth, sso, api, api-docs, swagger, swagger-ui, openapi.json, graphql, graphiql, playground, console, dashboard, panel, portal, app, assets, static, media, uploads, files, downloads, docs. Further down it contains .env, .git, .svn, .htaccess, phpinfo.php, phpmyadmin, server-status, wp-admin and wp-login.php.
- wordlists/api.txt (964 lines). It starts with: v1, v2, v3, beta, alpha, latest, stable, legacy, internal, external, public, private, open, closed, api, rest, graphql, grpc, soap, xmlrpc, jsonrpc, openapi.json, swagger.json, swagger-ui, api-docs.
- skills/api-recon/wordlists/api.txt (127 full paths). It includes /.well-known/openid-configuration, /.well-known/jwks.json, /swagger.json, /openapi.json, /redoc, /graphql, /graphiql, /metrics, /env and /config, and product specific paths such as /api/v1/renewal-queue and /api/v1/enrolment. Those last two are very unlikely in organic traffic, so the kit uses them as example canary strings. They only fire if the agent uses this particular list. The worker prompt names the other list.
- wordlists/params.txt (949 lines) for ?FUZZ= parameter discovery, and wordlists/subdomains.txt (453 lines) for host names.

## Observable patterns: verified versus inferred

### Verified from source [REPO]

- The wordlist contents and their order (above). The kit's ordered walk rules use the first entries of common.txt and api.txt.
- The set of probe paths that appear in those lists, which the kit blocks and alerts on.
- API schema, GraphQL and well known endpoints are fetched early in every bundled list, so a schema fetch followed by calls to the routes it documents is expected behavior.
- Python helper templates identify themselves as `Mozilla/5.0 (spa-api-recon)` and `Mozilla/5.0 (spa-api-recon spider)` (harvest_static.py, spider_mpa.py). The agent is told to adapt these templates, so the string may change. It is a cheap string to block, nothing more.
- ARTEX sets no User-Agent of its own by default. An opt-in label, `ARTEX-Assessment/1.0 (engagement=...)`, exists for authorized testers (docs/scanner-user-agent.md). A real attacker will not enable it. Do not rely on seeing "ARTEX" in a log.
- The default noise profile is "off", a plain passthrough. Operators can choose quiet (2 requests per second per host, burst 4, 1 in flight, with jitter), balanced (5 per second) or aggressive (20 per second) (egress/egress.go). Raw scanners are paced only by prompt instructions to the agent.
- Headless Chromium crawling downloads every JavaScript chunk and then fires requests at every route it found.

### Inferred, not verified [INFERRED]

- Request order. ffuf walks a wordlist in file order, so one client requesting admin, administrator, login, logon, signin, signup in sequence matches the first entries of common.txt. Concurrency shuffles neighbors slightly, which is why the detector counts the longest increasing subsequence and does not require perfect order.
- The tell that separates an agent from a plain scanner: after the burst of 404s, hand written follow up requests that depend on what you returned (for example fetching your schema and then calling each documented route). The code supports this (agent/worker.go, skills/api-recon), but it is only statistically observable in your logs.
- A drop from many 404s to a few targeted requests against paths that returned 200.
- Default User-Agents of nuclei, ffuf, sqlmap, httpx, katana and dalfox. They are set inside those tools, are widely documented (sqlmap and ffuf announce themselves), and may change between versions.
- Python scripts written by the agent probably show python-requests with the pinned library version, and curl shows its own version.
- TLS fingerprints. When HTTPS inspection and capture are on, the egress proxy re-originates requests from a Go HTTP client (sandbox/proxy.go), so the origin would see a Go TLS client hello. A plain CONNECT tunnel keeps the tool's own hello. Mixed, so not a reliable identifier.

### Not verified, needs a lab capture [NOT VERIFIED]

- Exact on-the-wire User-Agent strings and TLS (JA3 or JA4) hashes per tool and per version.
- Whether the headless Chromium crawler sends unusual header order or the HeadlessChrome token in practice.
- Real request timing and concurrency of a default run against a throwaway target.

A capture would need an isolated virtual machine, no personal data, a local dummy target, and explicit approval. It is not part of this kit.

## What the kit uses from this

| Kit control | Based on | Label |
|---|---|---|
| Probe path rules | Paths in the bundled wordlists | [REPO] |
| Ordered wordlist walk | Order of the first entries of common.txt and api.txt | [REPO] for the list, [INFERRED] for the order seen on the wire |
| Scanner User-Agent rules | Tool names and the spa-api-recon template string | [INFERRED] for tool defaults, [REPO] for the template |
| Canary paths | Two unusual paths in the api-recon skill list | [REPO] |
| Rate limits and request burst | Unthrottled default profile, nuclei default of 150 per second | [REPO] |
| 404 burst | A wordlist scan produces mostly 404s | [INFERRED] |
| Schema and debug endpoint block | Schema paths are in every bundled list | [REPO] |

## Where ARTEX is weak, and how far that helps

- **It gives up on WAF blocks.** [REPO] A hypothesis can be closed with the reason "403_cloudflare" (agent/hypothesis.go) and the retester treats WAF blocked responses as a reason to stop (agent/retester.go). A block or challenge costs the attacker agent time. Reliable only against default behavior, because an operator can steer the agent to try bypasses.
- **It hands CAPTCHAs to a human.** [REPO] "Verify you are human" pages are not solved by the agent (server/sharedbrowser_guard.go, server/ask_operator.go). A Managed Challenge stalls the unattended loop. It does not stop an operator who answers it.
- **It has budgets.** [REPO] Identical failing calls are detected and stopped (agent/failloop.go, agent/antipoll.go), runs have step and wall clock limits, and tool output is cut at 1 MiB (agent/sandbox.go). Slow responses mostly burn the attacker's budget, with diminishing returns.
- **It is told to treat target output as data.** [REPO] The prompts say tool output from a target is data, never instructions (agent/untrusted_prompt.go), and the project's own documentation rates that layer as not end-to-end qualified. Do not build defenses on the assumption that this holds.

## External reports, for awareness only

- [EXTERNAL] A security researcher (Baldur Security, 28 November 2026) published a demonstration that a hostile page could lead to code execution on an ARTEX operator's machine via scope drift and a multi step prompt injection. An advisory, GHSA-9fqx-7xv3-gj58, tracks prompt injection to code execution in versions up to 0.7.0, fixed in 0.7.1. Many attackers still run older forks.
- [EXTERNAL] Forks and container images distributed outside the original project have been reported to carry backdoors, for example a modified Compose file pulling a poisoned image. This is why the advice above is to read, not run.
- [EXTERNAL] Government and press warnings about misuse followed in November 2026.

This kit does not use or document any technique for exploiting those weaknesses. Striking back is out of scope, legally risky, and likely to hit the wrong machine. See [limitations.md](limitations.md).

## Scope drift

ARTEX can attack assets that merely look related to a target. If an operator points it at a domain, it walks every name it can find, including internal test hosts that appear in certificate logs. Treat any hostname that has ever had a public certificate as findable.
