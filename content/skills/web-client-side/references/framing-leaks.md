# Framing & Cross-Site Leaks — Clickjacking, XS-Leak

## Clickjacking (WSTG-CLNT-09)

Objective: confirm the target can be framed; if so, an attacker can overlay deceptive UI and trick users into real authenticated actions, **bypassing anti-CSRF tokens**.

```html
<html><body>
<iframe src="https://www.target.site" width="400" height="400"></iframe>
</body></html>
```
If the page loads inside the iframe without being broken out, it's vulnerable. Check specifically: does protection rely purely on JavaScript frame-busting (defeated if JS is disabled, or via the HTML5 `sandbox` iframe attribute: `<iframe src="..." sandbox></iframe>` strips the ability to frame-bust)? Is `Content-Security-Policy: frame-ancestors` set (the server-side defense — check via devtools Network tab response headers, or a `<meta>` tag in page source)? Is `X-Frame-Options` present and NOT stripped by an intermediate proxy? Check the **mobile/accessibility-mode variant of the site separately** — protections applied to the desktop site are often forgotten there, and an attacker can spoof a mobile user-agent to reach the unprotected variant even from a desktop victim.


### Lining up the click

**Test:** with your own test account as the victim, put a decoy under the target's button, align at `opacity:0.1`, then lower it to `0.0001`.
```html
<style>iframe{position:relative;width:700px;height:600px;opacity:0.1;z-index:2}
div{position:absolute;top:400px;left:80px;z-index:1}</style>
<div>Click me</div>
<iframe src="https://target.example/account?email=MARK@example.com"></iframe>
```
- **A form that fills from the URL** (`?email=`): the one click submits your value.
- **A confirmation step** (the action, then "Yes"): one decoy per click, each under its button ("Click me first", "Click me next"), placed against the page the previous click leads to.

**Proof:** the clicks on the decoys change the test account; restore it.
**Not it:** a framed page that shows no session: a `Lax` or `Strict` cookie (in Chromium also one with no `SameSite`) stays behind unless your page is same-site, and a browser may block or partition third-party cookies. For `Lax`, try the click in a window you open: `framing-advanced.md` § 1.

## XS-Leak — Cross-Site Information Leakage

Objective: infer a victim's state on a target origin *without reading the response body* (no XSS, no CORS misconfiguration), from observable browser side effects (timing, error events, frame counts, cache state) that leak a boolean or small-cardinality signal even when SOP blocks direct access.

**Attack primitive → what it leaks**:
```
Timing       → resource size / server-side complexity
Frame count  → content differences (conditional iframe rendering)
Errors       → access-control decisions (onload vs onerror)
Cache        → prior visits / prior state
Navigation   → auth state
Rendering    → text length
```

**XS-Search** — turn any of the above into a boolean oracle over a victim's authenticated search/query endpoint, then brute-force a secret character-by-character from "has results" vs "no results" (timing delta, frame count, CSP violation).

**Frame counting** — if a page renders a different number of iframes depending on victim state (e.g. search-results-found vs empty), an attacker can `window.open()` it and count:
```js
var win = window.open('https://example.org/search?q=guess');
setTimeout(() => {
  console.log("%d iframes detected", win.length);
}, 2000);
```

**Timing attacks** — measure response latency for API calls / fetch/XHR requests fired at the target origin from an attacker page; differences in processing time (DB query hit vs miss, conditional branches, larger result sets) leak the same boolean/cardinality signal without reading the body.

**Cache probing** — request a resource that's only cache-populated if the victim is authenticated or has visited a specific page, then time a second request for the same resource: fast (cache hit) confirms prior state, slow (cache miss, full round-trip) refutes it. Some variants combine this with a *forced cache eviction* (a CORS error or a POST to the same URL clears the cache entry), producing a cleaner before/after timing oracle than raw timing alone.

**Known-oracle catalogue** (non-exhaustive — see xsinator.com for a
live, browser-specific test matrix): Cache Leak via CORS-error cache
eviction; Cache Leak via POST-triggered eviction; `ContentDocument`
X-Frame leak (detect `X-Frame-Options` presence via
`contentDocument` access); COOP Leak (detect
`Cross-Origin-Opener-Policy` via popup-window reference behavior); CORB
Leak (infer `X-Content-Type-Options` + content-type combination); CORP
Leak (detect `Cross-Origin-Resource-Policy` via `fetch()` success/fail);
CORS Error Leak (leak a redirect *target URL* from the CORS error
message itself); CSP Directive/Redirect/Violation leaks (use an
iframe's `csp` attribute or a `securitypolicyviolation` event to detect
directives or cross-origin redirect targets); CSS Property Leak
(`getComputedStyle` after attempting to apply attacker CSS rules to
cross-origin content); Download Detection (`Content-Disposition`
triggers a download event observable from the opener); Duration/Redirect
Start leaks (`PerformanceEntry` timing deltas reveal whether a
cross-origin redirect occurred); ETag-header-length leak (response body
size inferred from `ETag` length alone); Event-Handler leaks
(`onload`/`onerror` firing on `<object>`/`<script>`/`<link
rel=stylesheet>` reveals whether the resource loaded successfully — a
very portable oracle); Frame-Count Leak (see above); History
Length Leak (`history.length` reveals whether a client-side JS redirect
happened); Id-Attribute Leak (`onblur` timing on a focusable element
reveals its `id` attribute); Max-Redirect / URL-Max-Length leaks (server
redirect chains detected by abusing browser redirect-count/URL-length
limits); Media Dimensions/Duration leaks (`<img>`/`<video>` natural
size or duration reveals image/video content indirectly); Performance
API variants of most of the above (empty-page, error, X-Frame, CORP,
download-detection — the Performance API often gives a cleaner signal
than the naive approach); SRI Error Leak (Subresource Integrity mismatch
error reveals content length); WebSocket Leak (Firefox/Chrome — detect
open WebSocket count on a page by exhausting the per-origin socket
limit and timing when your own connection attempt blocks).

**Tools**: RUB-NDS/xsinator.com (browser test suite covering the full known-oracle catalogue — run it against the target browser to confirm which oracles are actually exploitable pre-patch); RUB-NDS/AutoLeak (diffs DOM-graphs across two victim states to surface candidate leaks automatically rather than testing the catalogue by hand).

**Mitigation awareness for write-ups**: most of these are closed by `Cross-Origin-Opener-Policy: same-origin` + `Cross-Origin-Resource-Policy: same-origin` + `Cross-Origin-Embedder-Policy: require-corp` (the "COOP+COEP+CORP" isolation trio) or `SameSite=Lax/Strict` cookies denying the ambient-credential request — check which of these headers are already present before spending time proving a specific oracle end-to-end.


