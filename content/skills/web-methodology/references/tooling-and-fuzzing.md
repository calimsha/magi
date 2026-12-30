# Web Testing Tools & Fuzzing

## Fuzzing approach

On a web port a run listed, the inputs table your brief names already holds what content discovery found: `artifact_query` it before any request. The commands below are for further passes and for parameters.

```bash
# Wfuzz — FUZZ placeholder gets replaced per wordlist line
wfuzz -w userIDs.txt https://example.com/view_photo?userId=FUZZ

# Ffuf — same concept, Go-based, faster, recursive
ffuf -w userIDs.txt -u https://example.com/view_photo?userId=FUZZ

# Feroxbuster — directory/content discovery, recursive (the standard dirbuster here)
feroxbuster -u https://example.com -w endpoints.txt

# GoBuster — for its non-content modes only: DNS subdomains, vhosts, S3 buckets
gobuster dns --domain example.com -w /opt/lists/seclists/Discovery/DNS/subdomains-top1million-5000.txt
```
ZAP's built-in fuzzer supports both passive (observe traffic only) and active (send crafted payloads) modes.

## Which request and which input first

- Under a time or request budget, test the one request most likely to be flawed (it names a file, a URL, a query or an
  identifier, or parses what you send) before any sweep of the site.
- A structured value (a cookie `user:token`, a delimited, JSON or base64 value) is several inputs: split it and test
  each part with the others left as they were. What one part stores may show on another page.

## Rate strategy and the noise gate (`rules/core.md` §2)

Any bulk fuzz is a **`noise`-class action**: high-rate, target-visible (WAF/IPS logs, per-request app logs). The gate kind applies to the *sweep*, not the technique:

- **Bound the tool before it starts** — never run an unbounded default sweep on a client/bug-bounty target:
  ```bash
  # ffuf: -rate = requests/sec (hard cap), -t = concurrent threads
  ffuf -w /opt/lists/seclists/Discovery/Web-Content/big.txt -u https://example.com/FUZZ -t 5 -rate 20
  # feroxbuster: --rate-limit and --threads
  feroxbuster -u https://example.com -w /opt/lists/seclists/Discovery/Web-Content/big.txt --threads 5 --rate-limit 20
  # wfuzz: -r (or -s for sequential), plus -p host:PORT:TYPE proxy if routed
  ```
- **The light probe of every listed input** (one value a class, `reactions.tsv`) is `app-react`'s, at the scan policy's rate: no worker loop.
- **Choose the rate by target type**: a lab/CTF box tolerates unthrottled (`ctf` mode relaxes the gate, but the pod shares the operator's machine — bind CPU too per core.md §4); a client/bug-bounty target gets a conservative fixed rate (tens of req/s, not hundreds), declared up front. If the target owner's `noise` policy is `block`, raise `gate_request(kind="noise", ...)` with the tool, the list size, and the rate before starting, and continue other work meanwhile.
- **Sweep order is itself rate discipline**: a small common-wordlist pass (`common.txt`-class) before the big one. Deep passes only on what the shallow one surfaced.
- **Watch the first responses** for rate-limiting signals (429s, CAPTCHA, tarpitting) and stop the sweep there: a rate limit the target enforces is a sign of a block (`rules/core.md` §1).

## Wordlist selection

Prefer a target-tailored list built from recon output over a purely generic one when time allows:

- **Build custom first** from the target's own vocabulary: JS bundle paths (`web-api` recon/source-map mining), archive URLs (`web-recon`'s Wayback pass), linked-but-unlinked words from the app's content (spellings of product names, developer names, API terms).
- **Generic fallbacks** by purpose, in SecLists `Discovery/Web-Content/` under the pod's wordlist root (the assignment's `# Pod tooling` names it): `common.txt` (~4.7k) is the first content pass, `app-inputs`' own at each origin's root (`seen=discovery`), and by hand it is for a directory or a virtual host that run did not try, or a port with no run; `big.txt` (~20k) is yours for the second, on the hosts and directories the table shows (or when it found almost nothing), `raft-medium-*` (30-60k) and `DirBuster-2007_directory-list-2.3-*` (87k and up, `-small` included) only for an explicit deep pass; API paths need API-specific lists (SecLists `API` collections) not web ones; extensions with `-e` (`ffuf -e php,html,bak,old`) or per-extension passes.
- **Reference wordlist sources**: SecLists (the broadest general-purpose collection), FuzzDB, PayloadsAllTheThings, Big List of Naughty Strings, EdOverflow's Bug Bounty Cheat Sheet, Bo0oM Fuzz List, Open Redirect Payloads, XSS-specific lists (AwesomeXSS, payloadbox/xss-payload-list).

## Filters and recursion (how to keep the output readable and the run cheap)

- **Auto-calibrate out the custom-404**: `ffuf -ac` learns the target's "soft 404" (a friendly page that returns 200 for every path) and filters it; without it, a custom-404 app produces thousands of identical false positives.
- **Size/word filters after a first sample**: `ffuf -fs <size>` / `-fw <words>` against the observed 404/default response size; filter **after** seeing the baseline, not by guessing.
- **Recursion is opt-in and bounded**: `ffuf -recursion -recursion-depth 2` (feroxbuster recurses by default — cap it with `--depth`); unbounded recursion multiplies requests combinatorially. Recurse only into directories the first pass showed are real.
- **Keep the output as a file, read slices** (`rules/core.md` §4): every sweep writes `recon/<scope-item>-<scan>.<fmt>` (`-o` with `-of json` for ffuf), and the working read is `grep`/bounded slices, never a re-run because the result scrolled away.

## Evidence conventions for fuzz results

- **One file per sweep**: `/workspace/recon/<scope-item>-<content|params|vhost>-<wordlist-stem>.<fmt>` — the tool's own structured output plus its stderr log (`scout` role convention).
- **The finding cites the path, not the dump**: a discovered endpoint goes into the finding as the URL and the wordlist/line that found it; the full hit list stays in `recon/`.
- **Record per phase, not per hit**: after each sweep, `ingest_file` the structured output (ffuf's `-of json` file: `format="ffuf-json"`; feroxbuster's `--json -o` file: `feroxbuster-json`; katana's `-jsonl -o` file: `katana-jsonl`; httpx's `-json` lines: `httpx-json`; nuclei's `-jsonl -o` file: `nuclei-jsonl`, each match a low-confidence lead, never a finding; another tool's: one `record_map` call with `facts` for the surfaced paths).
- **Negative sweeps are coverage evidence**: "no content found under common.txt at rate X" is a real coverage row — record it.

## Timing oracles (the response never changes)

**Assumption:** two requests answered identically were handled identically. A parameter that is read, a lookup, an
exception or an extra parser moves the response time even when nothing else moves.

**Signal:** a fuzzed name, header or character changes nothing visible; a WAF eats error and sleep payloads; a blind
sink is suspected (SSRF, injection, server-side parameter pollution).

**Test** (within the engagement's rate):
- Pair: about 30 alternating samples of `GET /path?<name>=x` and of a random name; compare the lowest quartile, not the
  mean. Over HTTP/2 put both in one packet, read which answers first, then swap their order.
- Does a header's host get resolved: `Host:` or `X-Forwarded-For:` set to `u1.<your-canary>` twice, then a fresh
  `u2`: the repeat drops when a lookup was cached.
- Is your value placed in an inner URL: `?id=57%23` against `?id=57%21`.

**Proof:** the difference repeats, survives the reversed order, and a second effect agrees (a DNS hit, a cache hit, a
nearby endpoint that answers openly). Timing alone is a lead.

**Not it:** connection warm-up (drop the first request), rate limiting, CDN variance, a difference random names show too.

## Template scans on one host

The harness's `ext-detect` ran nuclei on this host only for the technology it showed, and `ext-exposed` some templates of
files left on a server, whose matches are `nuclei:` facts. The generic templates neither ran are yours to run, once, on your own host, at the engagement's rate (`-rl`, never above `roe.scan`
`http_rps`), with the exclusions the pipeline uses:

```bash
nuclei -u https://host.example -tags panel,exposure,misconfig -etags intrusive,dos,fuzz,bruteforce,rce,sqli,default-login \
  -rl <http_rps> -ni -duc -dr -jsonl -silent -o /workspace/recon/<scope-item>-nuclei-generic.jsonl
```

Where a run of `ext-exposed` asked this host (`skill_ref('external-methodology', 'exposure')`, "Files the recon asked for"), add
`-eid /workspace/pipelines/<run>/ids.txt`, the templates it sent. Those that ask for more names (`laravel-env`, `web-config`, `docker-compose-config`, `mysql-dump`,
`phpinfo-files`, `zip-backup-files`) send a few of its pages again.

nuclei puts the engagement's browser in place of the name a template sends by itself. A template whose check is that name
(`grep -i user-agent:` in it) runs with `-H 'Accept-Language: en'`, which leaves the browser's name out.

Read the file in slices and `ingest_file` it (`format="nuclei-jsonl"`). A hit is an observation: prove it on the host
before it is a finding. One run per host; a cluster's other hosts get a deterministic re-check of what you proved, not
the whole set again.

## General testing tools

**Proxies**: ZAP, Burp Suite (Community or Pro), Fiddler (dev-oriented but occasionally catches traffic other proxies miss via its Windows HTTP API hooks).

**Browser extensions**: HTTP Header Live, Multi-Account Containers (isolated cookie jars per test identity, for `web-authz`'s horizontal/vertical access tests), Tamper Data / Cookie Editor, Web Developer toolbar.

**Slow-HTTP DoS tooling**: `Slowloris`/`slowhttptest` hold connections open to exhaust a server's worker pool — an availability attack on a live service. Run a DoS technique (slow-HTTP included) only when the ROE explicitly authorizes availability testing, and only after raising `gate_request(kind="noise", ...)`.
