# Framework Cache Differentials — Next.js/RSC and Data-Request Variants

Extends `cache-poisoning.md`; its **buster, gate, cleanup** rule applies to every probe here. Use when the target is a React/Next.js (or similar SSR) app behind a CDN: one URL can return *different representations* (HTML, RSC "flight" payload, JSON data route, prefetch response) selected by **request headers or query parameters**, and the cache must key on all of them. Next.js middleware-bypass classes are out of scope.

## 1. Fingerprint the framework and its cache signals

- `X-Powered-By: Next.js`, `/_next/static/`, `/_next/data/<buildId>/…json`, `/_next/image?url=…&w=…&q=…`, flight markers `self.__next_f.push(` in HTML.
- Cache headers: `x-nextjs-cache: HIT|MISS|STALE|REVALIDATED` (ISR/data cache), `x-nextjs-prerender: 1`, `x-nextjs-stale-time`, `Cache-Control: s-maxage=…, stale-while-revalidate`, the CDN's own (`Age`, `X-Cache`, `CF-Cache-Status`, `x-vercel-cache`, `Via`).
- Version: `buildId`, framework error pages and the exact package versions where discoverable; hand a pinned `next@<ver>` to `cve-research` (`component=next@<ver>`), because published advisories (below) are version-bounded.

## 2. Representation selectors to test

| Selector | What it changes | Cache question |
|---|---|---|
| `RSC: 1` request header | App Router returns the **flight payload** (`Content-Type: text/x-component`) instead of HTML | Does the CDN key (or `Vary` on) `RSC`? If not, a flight response can be served to a browser, or HTML to an RSC client |
| `Next-Router-State-Tree`, `Next-Router-Prefetch`, `Next-Url` headers | which segments/prefetch variant is rendered | same: unkeyed header that changes the body |
| `?_rsc=<hash>` query | cache-busting hash the client adds for flight requests | does the CDN ignore the param (so the flight and HTML requests collide) or treat it as part of the key? |
| `x-nextjs-data: 1` / `/_next/data/<buildId>/<route>.json` | the JSON data route for pages-router/ISR pages | is the JSON route cached under a key that a normal HTML request can also hit? |
| `Accept`, `Accept-Encoding`, `Accept-Language`, `Cookie` (draft-mode/preview), `Host`/`X-Forwarded-Host` | locale/variant/preview rendering | is `Vary` honored by the CDN; can a preview/draft response be stored under a public key? |
| `/_next/image` parameters (`url`, `w`, `q`) | image optimizer fetches remote/same-origin images | allowed hosts (`remotePatterns`), cache key per (url,w,q); SSRF-class reach → `skill_ref('web-injection-ssrf', 'detection-vectors')` |

## 3. Differential test (no poisoning)

1. Pick a **unique cache-buster path/query** you control and prove it creates a separate entry (`cache-poisoning.md` buster rule).
2. For each selector: request A (baseline), request B (selector added), request C (baseline again). Record `Content-Type`, `Vary`, `Cache-Control`, `Age`/hit headers, body hash.
3. **Positive differential**: B differs from A in body or type, **and** C (a clean request with no selector, from a different connection) returns B's body, or the CDN's `Age` increments for a key B created. That means a representation selector is unkeyed.
4. **Negative control**: with a selector the app ignores (`X-Probe: 1`) A, B and C are identical; with `Cache-Control: no-cache` on the request the CDN revalidates.
5. Stop at the **observation**. Storing attacker-influenced content under a live (non-buster) key needs the approved `state-change` gate and a cleanup record per `cache-poisoning.md`. A flight-vs-HTML swap is availability impact (users see a raw payload), not XSS, unless the stored body carries attacker-controlled executable content.

## 4. Published Next.js cache advisories to match against the version

- **CVE-2024-46982 / GHSA-gp8f-8m3g-qvj9** — pages router, non-dynamic SSR routes, Next.js 13.5.1 to 14.2.9: a crafted request coerces caching of a route meant not to be cached and emits `Cache-Control: s-maxage=1, stale-while-revalidate`, which upstream CDNs may also cache. Fixed 13.5.7 / 14.2.10. App-router-only and Vercel deployments are unaffected.
- **CVE-2025-49826** — Next.js DoS via cache poisoning; affected/fixed versions and conditions are in the CVE record, read it before testing.
- Treat each as a **version-bound lead**: confirm the exact framework version and the CDN behaviour on your own buster key before reporting. A patched version with an unkeyed `RSC` header at the CDN is still a CDN-configuration finding.

## 5. Other SSR frameworks

The same questions apply wherever a URL has a "data request" variant selected by a header/suffix/param: Remix/React Router single-fetch (`.data` suffix, `_data` param), Nuxt payload files (`_payload.json`), SvelteKit `__data.json`, Astro/Gatsby page-data JSON. For each: is it cacheable, which selector chooses it, does the CDN key it, can the origin's `Vary` be trusted.

## Completion

Per selector: baseline/variant/clean-request evidence (headers + body hash), whether `Vary` was honored at each layer, the buster key and its TTL, and either the clean negative or the gated, cleaned-up positive.
