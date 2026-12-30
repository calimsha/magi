---
name: web-injection-http
description: "Test HTTP framing and header trust for request smuggling, HTTP/2 desync, CRLF splitting, Host injection and cache poisoning. OWASP WSTG HTTP-message-framing and header-trust injection testing (WSTG-INPV-15, INPV-17; INPV-16 HTTP-incoming-requests is not covered) — CRLF injection into header-building code (session fixation via injected Set-Cookie, XSS via injected raw response, open redirect via injected Location, log injection, encoding filter bypass), HTTP Response Splitting, HTTP Request Smuggling & desync (classic CL.TE/TE.CL/TE.TE, the modern CL.0/0.CL and Expect-based desync endgame, response queue poisoning, connection-state and pause-based desync, browser-powered/client-side desync CSD), HTTP/2 downgrade smuggling (H2.CL/H2.TE, header/name/request-line/pseudo-header injection, request tunnelling, :scheme/:authority abuse, H2C), Host header injection/trust abuse (password-reset poisoning, private vhost access), and web cache poisoning incl. cache entanglement (keyed/unkeyed inputs, cache-key normalization/injection, parameter cloaking, fat GET, unkeyed method). Use whenever user input reaches an HTTP header value, or whenever a proxy/load balancer/CDN sits in front of a backend with an independent HTTP parser or a shared cache."
cwe: [CWE-93, CWE-113, CWE-349, CWE-444]
---

# Web HTTP Smuggling & Header Injection

**Family boundary**: split out of `web-injection-other` — this skill is every technique that exploits a frontend/backend disagreement over HTTP message framing, header trust, or cache keying: CRLF injection (of which HTTP Response Splitting is the classic proxy/cache consequence), HTTP request smuggling & desync (HTTP/1.1 and HTTP/2-downgrade), Host header injection, and web cache poisoning. The rest of the non-SQL/XSS injection classes stay in `web-injection-other`; XML-pipeline injection is `web-injection-xml`, SSRF is `web-injection-ssrf`, insecure deserialization is `web-injection-deserialization`. Confirm scope before running anything active — request smuggling in particular can corrupt or hijack another user's in-flight request, not just your own; probe with a timing test before anything socket-poisoning.

## Using the references

| Class | Reference |
|---|---|
| `%0d%0a` reaching a response header, redirect or cookie (splitting, WSTG-INPV-15), or a decoded value copied into the upstream request (`proxy_pass …$uri`, a custom header) and turned into a desync | `references/crlf-splitting.md` |
| A proxy or CDN in front that reuses HTTP/1.1 upstream connections, answers out of order (WSTG-INPV-15, smuggling): CL.TE/TE.CL, CL.0/0.CL/Expect/RQP/connection-state/pause, browser-powered CSD; pipelining told from smuggling before reporting; what a confirmed desync yields (frontend rules and headers, another user's request, cache) | `references/request-smuggling.md` |
| HTTP/2 at the edge, HTTP/1.1 behind it: H2.CL/H2.TE, header/pseudo-header injection, tunnelling, H2C | `references/http2-smuggling.md` |
| The usual desync probes are blocked, or `Alt-Svc: h3` is offered: TE.0, chunk-extension/line-terminator ("funky chunk") and trailer differentials, TE.TE obfuscation, HTTP/2 CONNECT, HTTP/3 races, HTTP/2 control-frame DoS (version-check only); **lab-only/bounded proof rules** | `references/desync-parsing-quirks.md` |
| A link, redirect or reset mail built from `Host` or `X-Forwarded-Host` (WSTG-INPV-17), an internal vhost, a `502`/`504` or a callback when `Host` changes, absolute-form targets; a request or trace ID the app echoes, logs or passes on | `references/host-header.md` |
| A WAF or auth filter in front of an HTTP/2 edge (body-dependent block page, ext_authz/ForwardAuth, `CONNECT` ACL, ALPN without `h2`): what it decides before the body, and on which protocol | `references/h2-framing-filters.md` |
| `X-Cache` or `Age` on a response a header or parameter changes, a header or cookie reflected into a cached page or its script URL, a CDN that caches scripts by rule, a path that keys under a static asset: web cache poisoning, `Vary`, application caches, cache-key probes | `references/cache-poisoning.md` |
| Framework cache differentials — Next.js/RSC `RSC`/`_rsc`/data-route selectors, `x-nextjs-cache`, published cache advisories, other SSR data routes | `references/framework-cache.md` |

## Next steps

- A filter blocks your probe at the edge → `references/h2-framing-filters.md` before concluding the input is rejected by the app.
- Desync/smuggling and cache poisoning often trace to a reverse-proxy/CDN gap → `skill_ref('web-config', 'infra-proxy')` for the infrastructure-side view.
- Cache **deception** (the sibling attack: stealing private cached content, vs. poisoning here) → `skill_ref('web-config', 'csp-cache')`.
- Host header trust leaking into a password-reset link → `skill_ref('web-auth', 'reset-recovery')`.
- Desync outcomes, their `state-change` / `cred-use` gates and cache poisoning's buster/gate/cleanup rule → `references/request-smuggling.md` and `references/cache-poisoning.md`.
- Remediation for the desync family is HTTP/2 upstream end to end (edge-only HTTP/2 is not enough: any HTTP/1.1 hop or cache tier below still carries the class); the exact list is in `references/request-smuggling.md`. `web-methodology` covers the overall WSTG framework and report structure.
