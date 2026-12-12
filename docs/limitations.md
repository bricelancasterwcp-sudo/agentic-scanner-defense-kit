# Limitations

This kit raises the cost of automated probing. It does not make a site safe. This page lists what it cannot do, where it can hurt you, and what an edge rule can and cannot see compared with your origin.

## What each control catches, and how it fails

| Control | Catches | Easy evasion | False positive risk |
|---|---|---|---|
| Probe path block | Default wordlist scans | Skip those paths, or use a custom wordlist | Low, unless your site really serves one of them (a public config.json, a WordPress site) |
| Scanner User-Agent block | Lazy runs of named tools | One flag changes the User-Agent | Low for named tools. High if you block generic libraries, which this kit does not |
| Schema and debug endpoint block | Schema fetches and doc page probes | Guess routes without the schema | Low, but you may break your own docs |
| Route allowlist (challenge) | Everything off your known routes, including path guessing | Only known routes stay reachable, so evasion needs a bug in a known route | Medium on first deploy: an asset or webhook missing from the list gets challenged |
| Per IP rate limit | Default speed runs (nuclei defaults to 150 requests per second) | Quiet profile (2 requests per second), IP rotation | Medium for busy single page apps, and for many users behind one NAT |
| 404 burst (detector, paid edge plans) | Brute forcers | Slow down, or only request known routes | Low to medium: broken deploys and stale sitemaps cause 404 bursts |
| Ordered wordlist walk (detector, Sigma) | Default ffuf style runs | Shuffle or replace the list | Low. Sigma needs strict order, the detector tolerates small reordering |
| Managed Challenge | Unattended agents, which tend to stop at a CAPTCHA | A human answers it, or a solver service does | Medium: breaks non browser clients such as apps, webhooks and game clients |
| Access gate | Everyone not on the list | Account takeover of an allowed email | Low |
| Canary path | Anything that finds the path in a wordlist or a script | Never touch the path | Very low, if nothing links to it |

## Evasion limits, plainly

- A quiet agent with a browser User-Agent that only requests documented routes will pass every rule in this kit. In the synthetic test fixtures it produces one low severity schema alert and nothing else.
- Residential or rotating IPs defeat per IP counting. A slow scan spread over many addresses looks like many harmless visitors.
- Wordlists change. The ARTEX wordlist heads in this kit are a snapshot. An operator can swap them in one line.
- Any string in a User-Agent rule can be changed by the attacker. A hit is a signal. A miss tells you nothing.
- Passive recon (certificate transparency logs, web archives, search engines) happens without a single request to you. Hostnames you thought were hidden are findable. A wildcard certificate hides names in transparency logs but not from a DNS sweep.
- Edge blocks do not remove bugs. If a real route has an injection or authorization flaw, the attacker needs one request that looks normal.

## Edge versus origin: what each can and cannot see

| | Edge (Cloudflare, a CDN, a WAF) | Origin (nginx, Caddy, your app logs) |
|---|---|---|
| Real client IP | Yes | Only if you restore it from CF-Connecting-IP and trust it correctly. Behind a tunnel the connecting address is 127.0.0.1 |
| Blocked requests | Counted in Security Events, never reach you | Never seen, so the detector cannot alert on them. Review edge events too |
| Request volume across all your hosts | Yes | Per server only |
| Response codes from your app | Only on plans that can count by response code | Always (404 bursts, served 200s on sensitive paths) |
| Application context (logged in user, route semantics) | No | Yes |
| TLS and HTTP fingerprints | Yes, on some plans | Rarely |
| Cost of a block | Almost nothing | Your CPU, your bandwidth |

Practical consequence: put blocks at the edge, and run the detector at the origin for the traffic that gets through. Use both. The detector will go quiet for attackers the edge already stops, which is the point.

## Free plan constraints

- Five custom rules and one rate limiting rule. The kit fits that exactly, so there is no spare slot for an empty User-Agent rule (a suggested expression is in the Cloudflare output).
- No regular expressions, so rules use exact matches, prefixes and substrings.
- Rate limiting counts per IP over 10 seconds and blocks for at most 10 seconds.
- A response code based 404 limit is not available, which is why the 404 burst detection lives in the detector and in Sigma.

## False positives you should expect

- **Your own tools.** Uptime monitors, payment webhooks, update checkers, health probes, mobile apps and scripts. Find their User-Agents and paths in Security Events before you switch a rule from challenge to block, and use `--allow-ip` and `--allow-ua` in the detector.
- **Real files at probe paths.** A public `config.json` or WordPress admin pages trip the probe rule. Remove those entries from rules.json if they are real on your site.
- **Challenge pages on API calls.** A Managed Challenge on a request made by JavaScript or a native app fails silently. Use Turnstile in the page, or Access with a service token, for those.
- **Security researchers.** A friendly researcher using a named tool is indistinguishable from an attacker. Publish a security contact if you want them to tell you.
- **Shared addresses.** Many people behind one NAT or a mobile carrier can trip a per IP burst.
- **Search engines and archives.** Crawlers hit schema and robots paths. The detector rates schema requests low for that reason.

## Detector specific limits

- It sees only the lines you give it. Lines it cannot parse are counted and skipped, not guessed.
- It trusts the CF-Connecting-IP value when a log carries it. If the origin is reachable directly, an attacker can forge it. Use `--ignore-cf-header` then.
- Time comes from the log. Mixed time zones in one file are handled when the log states an offset. Logs without a zone are read as UTC.
- Memory grows with the number of requests in the files you read. For very large logs, rotate and scan one day at a time.
- Thresholds are defaults, not science. Tune them to your normal traffic.

## What this kit will not do

It will not ban anyone automatically, and it contains no hack back or counter exploitation code. Reasons: computer misuse laws apply to the other machine too, the source address may be a hijacked host belonging to an innocent third party, and techniques that rely on tricking a model are unreliable and easy to aim wrongly. Report abuse to the network operator instead.

## Where the evidence is thin

Fingerprints in [artex-profile.md](artex-profile.md) are labelled by how they were learned. Anything marked inferred or not verified, such as exact on-the-wire User-Agents, TLS fingerprints and request timing, comes from reading code and documentation, not from a packet capture. A lab capture in an isolated virtual machine would settle it. That is future work and it needs explicit approval first.
