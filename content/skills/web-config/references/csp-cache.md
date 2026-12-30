# CSP & Web Cache Deception

## Content Security Policy (WSTG-CONF-10)

Objective: evaluate whether the policy actually reduces XSS/clickjacking surface, not just that the header exists.

```bash
curl -s -D- https://<TARGET>/ | grep -i content-security-policy
```
`Content-Security-Policy-Report-Only` alone means **nothing is enforced**. CSP via `<meta>` can't carry `frame-ancestors`/`report-uri`/`report-to`/`sandbox`; those need the HTTP header.

Flag: `unsafe-inline`, `unsafe-eval`, wildcard sources (`*`, `https://*`, `*.cdn.com`; check whether an allowlisted domain hosts JSONP or user-controlled content: a direct bypass), missing `frame-ancestors` (clickjacking), missing `object-src`/`base-uri`.

Nonce-based policies: nonces must be cryptographically random and **regenerated per response**; a reused or predictable nonce is a full bypass. `strict-dynamic` propagates trust from nonce/hash-trusted scripts, so a trusted script that loads attacker-controlled content undermines the policy.

Controlled bypass attempts (explicit authorization only): inline script injection, `data:` URL payloads, JSONP callback abuse on an allowlisted domain, DOM-clobbering/gadget chains through trusted script sources. Successful execution = misconfiguration confirmed.

**Trusted Types** (DOM-XSS sink enforcement): `require-trusted-types-for 'script'` makes direct DOM sinks (`innerHTML`, `eval`, `script.src`, …) reject plain strings unless produced by a policy; `trusted-types` allowlists policy names (`'none'`, `*`, `'allow-duplicates'`). Flag a permissive policy, not just absence: `trusted-types *`, a `default` policy that returns input unchanged, or policy bodies that do not sanitise. In `Content-Security-Policy-Report-Only` nothing is enforced; browsers without support ignore it. Missing Trusted Types alone is not an exploitable finding, and its presence does not prove safety. Sink-level reading and testing → `skill_ref('web-client-side', 'xss-html-css')` (DOM-Based XSS). When script is blocked but HTML injection survives, dangling-markup injection (same file) may still exfiltrate.

A strict policy: no `unsafe-inline`/`unsafe-eval`, nonce- or hash-based script control, `object-src 'none'`, `base-uri 'none'`, explicit `frame-ancestors`. Tools: Google CSP Evaluator, ZAP passive scan, CSPBypass.

## Path Confusion / Web Cache Deception (WSTG-CONF-11)

Objective: make a shared cache store a *private* response (profile page, API token, CSRF token) under a URL an unauthenticated attacker can later request. Deception needs two parties to disagree about the URL: the origin returns the dynamic page for a path the cache treats as static (suffix, delimiter or normalization difference), and the cache stores it despite `Cache-Control: private/no-store` or an absent `Vary: Cookie`. RFC 9111 defines what a compliant cache may store.

**Prerequisites.** Two accounts you own: V (the "victim", with a unique marker in its profile such as `wcd-marker-<random>`) and an anonymous curl with no cookies (the attacker). Use a unique cache-busting path component per probe so no real user can ever request the stored URL. Deliberately storing a response in a shared cache is `state-change`: say so in the gate request.

**1. Map the cache** (read-only). Fetch a known static asset twice and read the cache headers: `X-Cache`, `CF-Cache-Status`, `X-Cache-Hits`, `Age`, `Via`, `X-Served-By`, `Cache-Control`, `Vary`. Record what turns a MISS into a HIT, the TTL, and whether the key includes the query string (test `?r=1` vs `?r=2`). Note the *rule type*: extension list (`.css .js .ico .png .jpg .gif .svg .woff .map`; defaults differ per CDN), static directory prefix (`/static/`, `/assets/`, `/images/`), or "cache everything" with origin headers overridden. `CF-Cache-Status: DYNAMIC` or `Age` always 0 on a static-looking URL means that rule is not in play.

**2. Pick sensitive dynamic targets**: `/account`, `/profile`, `/settings`, `/api/me`, `/api/v1/user`, order or invoice pages, and any page that embeds a CSRF token or API key. Fetch each as V and note `Cache-Control` and `Set-Cookie`; a response with `no-store` is only exploitable where the cache ignores it (CDN override rule), so test anyway but expect fewer hits.

**3. Probe path-mapping discrepancies.** **Assumption:** cache and origin read the same path, the same end of it and the same static/dynamic class from one URL. Find the origin's delimiters first, do not guess them from the framework: compare `/account`, `/accountaaa` and `/account<d>aaa` for every ASCII `<d>`, raw and percent-encoded. `<d>` delimits when the third answers like the first and the second does not. Then as V, one request per variant, each with a fresh random token `<r>`, watching whether the response still contains the marker and whether the cache headers show it stored (MISS then HIT on a second V request):

| Discrepancy | Probes | Typical origins |
|---|---|---|
| Suffix appended to the path | `/account/<r>.css`, `/account/<r>.js`, `/account/<r>.ico`, `/account/<r>.png` | routers that ignore extra segments (Express wildcard, Django over-broad `re_path`, PHP `PATH_INFO`) |
| Format extension | `/account.css`, `/account.json`, `/account.js` | Rails `respond_to` formats, Spring suffix matching on old versions |
| Delimiter the origin cuts at and the cache does not | `/account;<r>.css` (matrix params), `/account%00<r>.css`, `/account%0a<r>.css`, `/account%23<r>.css`, `/account%3f<r>.css`, `/account.<r>.css` | Spring/servlet `;`, Rails `.`, OpenLiteSpeed `%00`, Nginx `%0a` behind a `rewrite` rule, `#`/`?` decoded by origin only |
| Origin decodes and resolves dot-segments, cache matches a static prefix first | `/assets/..%2faccount?<r>`, `/static/%2e%2e/account?<r>` (needs a cacheable prefix rule) | origins that normalize `..%2f`; cache keys on the raw prefix |
| Cache normalizes, origin does not | `/account<d>%2f%2e%2e%2fstatic/<r>`, `<d>` an origin delimiter the cache ignores | caches that decode and resolve before applying a directory rule |
| Exact-file-name rule | `/account<d>%2f%2e%2e%2frobots.txt?<r>`, also `favicon.ico` | the same; the rule names one file, so only the query can isolate the probe |

Where the cache resolves before keying, the stored entry sits under the *resolved* path: V's page can land on the real `/robots.txt` or asset key. Send those only with a query buster proven part of the key; otherwise it is live-key poisoning (`skill_ref('web-injection-http', 'cache-poisoning')`, its gate and cleanup).

Stop probing when a variant gives the marker with a stored-looking header set; one working variant is the finding, and enumerating all of them multiplies noise.

**4. Prove with the victim/attacker pair.** (a) Control: as anonymous, request the exact URL `/account/<r>.css` *before* V does: expect a login redirect, 404 or an empty marker. (b) As V, request it once: the response contains the marker. (c) As anonymous, request the same URL: a response containing V's marker with `X-Cache: hit`/`Age > 0`/`CF-Cache-Status: HIT` proves deception. (d) Negative control: `/account/<r2>` (no extension) as V then anonymous must not leak. Keep the marker the only private data you ever place in the cache.

**5. API and token variants.** Repeat for JSON and token endpoints (`/api/me/<r>.js`, `/graphql` GET with a persisted query hash: see `skill_ref('web-api', 'graphql')`, APQ section) and for pages embedding a CSRF token or session-linked key: a cached token that anonymous can read is an account-takeover chain with `web-session`'s CSRF tests, not just an info leak.

**False positives.** The anonymous response carries the marker because the data is public; a HIT on a login page; a browser-cache hit instead of the CDN (use curl, check `Age`); `Vary: Cookie`/`Authorization` in the response (cache is keyed per credential); a CDN that stores only after a second request: repeat the V request twice before concluding "not stored".

**Cleanup and completion.** Ask the owner to purge the probe URLs if the cached body held anything beyond your marker; otherwise let the TTL expire and record it. Done when the cache layer and rule type are recorded, each sensitive target has a result per discrepancy class tried, and every positive has the (a)-(d) four-step evidence. Remediation to cite: mark private responses `Cache-Control: private, no-store`, key caching on `Content-Type`/explicit route allowlists rather than extensions, align path normalization and delimiter handling between cache and origin, and return 404 for unknown suffixes.

**Siblings:** cache *poisoning* (injecting a harmful response into a shared cache, vs. deception's theft of private content) lives in `web-injection-http` (`skill_ref('web-injection-http', 'cache-poisoning')`).
