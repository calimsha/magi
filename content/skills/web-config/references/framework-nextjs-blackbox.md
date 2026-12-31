# Next.js — Black-Box Surface

The middleware and RSC n-day triage
is in `references/framework-debug-python-ndays.md` §7; React Server Component sink analysis is in
`skill_ref('web-injection-deserialization', 'rsc-modern-frameworks')`. Test HTTP, WebSocket and public build
artefacts against the deployment as it is exposed (production build behind the real proxy); the white-box
counterparts are `skill_ref('code-audit-methodology', 'framework-checks')` for server routes and
`skill_ref('code-audit-methodology', 'next-rsc-advisory-triage')` for the Next.js/RSC advisories. Reads only until the
state-change gate is asked; created fixtures are recorded and removed.

## Fingerprint and build inventory

| Signal | Confirms |
|---|---|
| `x-powered-by: Next.js`; `/_next/static/` asset paths; `<script id="__NEXT_DATA__">` | Next.js (Pages router for `__NEXT_DATA__`) |
| `x-nextjs-cache: HIT/MISS/STALE`, `x-nextjs-data: 1` | fetch/RSC cache present; Pages-router data fetch |
| `x-middleware-rewrite` / `x-middleware-redirect` | middleware ran on the request |
| `x-vercel-id` | hosted on Vercel (provider may mitigate middleware CVEs) |
| `Vary: RSC, Next-Router-State-Tree, Next-Router-Prefetch`; `Next-Action` on POSTs | App Router Flight/Server Actions |
| `/_next/static/<buildId>/_buildManifest.js`, `_ssgManifest.js` | build artefacts; the build ID may differ each release |

Determine the deployed build ID (`/_next/static/<buildId>/_buildManifest.js`), whether App Router
(`/_next/static/chunks/app/`) and Pages Router (`/_next/static/chunks/pages/`) coexist, and the Next.js/React versions
from build metadata or a stack trace. Record the version as a component fact and let `cve-research` match advisories
(middleware bypass CVE-2025-29927, React2Shell CVE-2025-55182 and the RSC decoder class, image optimizer and Server
Action advisories); a version banner by itself only hints and does not establish a finding.

## Route and secret discovery

```bash
curl -s https://<TARGET>/ | grep -oE '/_next/static/[^"]+' | head
curl -s https://<TARGET>/robots.txt https://<TARGET>/sitemap.xml | head -40
curl -s https://<TARGET>/path/to/page | grep -o '__NEXT_DATA__[^<]*' | head -c 2000
```

- **Build manifests and chunks**: `__BUILD_MANIFEST.sortedPages` in the console or manifest body, `_buildManifest.js`
  (`sortedPages`) and `_ssgManifest.js` list the route inventories; chunk filenames map to routes
  (`chunks/pages/admin.js` → `/admin`, `chunks/app/.../page-*.js` → App Router segments). Request the manifest and the
  chunks; a 404 route that has a chunk in a newer build is a strong hint it is deployed.
- **Source maps**: `/_next/static/**/*.js.map` may expose the original server/client source, route table, prop
  shapes, server-action IDs and internal endpoints. A served source map is an information-disclosure finding by
  itself once its content is shown, and it turns every 40-character hex `Next-Action` ID into a function name.
  Cross-check with `skill_ref('code-audit-languages', 'lang-node-ts')` only when the map is a whole app worth reading.
- **Client bundle mining**: grep downloaded chunks for `pathname:`, `href:`, `serverActions`, `__next_route__`,
  `/api/`, and secret-looking assignments (`API_KEY`, `SECRET`, `TOKEN`, `PASSWORD`). `NEXT_PUBLIC_*` values are
  public by design; a secret (`STRIPE_SECRET`, `DATABASE_URL`, `JWT_SECRET`) shipped under a public prefix is a
  configuration finding. What a repository name, an empty token setting or a vendor's key is worth:
  `skill_ref('web-recon', 'metafiles-content')`.
- **Server Action discovery**: a POST with `Next-Action: <id>` and a streamed body invokes a Server Action. IDs appear
  in build output, source maps and hydration/flight data; they may be stable across deploys, so treat a live leaked
  ID as a route, not a one-off. Map IDs to names where possible, then invoke an action outside the UI: replay with a
  foreign object ID, without the auth cookie, with each alternate content type (`text/plain;charset=UTF-8`,
  `application/x-www-form-urlencoded`, `multipart/form-data`), with arrays versus scalars in the argument payload,
  and with an expired/other-user token. An action that assumes the client's role or object ownership is the gap;
  compare with the UI's normal flow.
- **`__NEXT_DATA__` / flight over-fetching**: parse `props.pageProps` (Pages) and streamed RSC payloads (App) — fetch
  the raw HTML's script tag and `jq` the JSON rather than reading only the rendered DOM. Look for full user objects,
  internal IDs, email, role, tokens, fields meant only for admins, records pulled by a select-all ORM query, and `_metadata`/`__typename` blocks
  the UI never renders. Compare your own page with another role's or unauthenticated view where allowed; a field
  only present for one role is not over-fetch if the role is allowed it.

## Runtime, middleware and router divergence

- **Middleware vs handler**: middleware runs on Edge and its checks may not match path normalization in the route
  handler. Version triage and the `x-middleware-subrequest` probe for CVE-2025-29927 are in
  `references/framework-debug-python-ndays.md` §7: confirm the deployed Next.js version, host and that middleware is
  the authorization boundary; a protected page returning 200 where the control redirects/401s is the proof, and a
  route handler that re-authorizes is a negative result. Do not rely on the n-day header alone: versions outside the
  affected range ignore it, a hosting layer may strip it, and a middleware-only auth check is not data-boundary
  protection even when no header bypass exists. Test path-normalisation differences regardless of version:
  `/admin/`, `/admin//`, `//admin`, `/api/./users`, `/api/%2e/users`, trailing slash and case variants; test duplicate
  query keys (`id=1&id=2`), duplicate cookies and array syntax (`filter[]=a&filter[]=b`) where middleware reads the
  first value and the handler the last or an array.
- **Edge vs Node**: a check that needs a Node-only module (crypto, filesystem, DNS lookup, custom auth library) cannot
  run on Edge; the same route exported to both runtimes, or a route moved from Node to Edge, may silently skip the
  check. Compare responses from an Edge-routed path and its Node twin if both exist. Header trust (`x-forwarded-*`
  parsing, `X-Forwarded-For`/`X-Real-IP`, client IP for geo/IP gates) differs by runtime; test spoofed headers
  against an IP-gated route.
- **Three router paths**: the same operation can exist in the App Router, Pages Router and a Route Handler with
  different auth code. Send the
  same probe to each path/host (`/api/...`, `/pages/api/...`, route handler) as anonymous, user A and user B; a
  request denied on one and served on the other is the finding.
- **Preview/draft mode**: preview endpoints (`/api/preview?secret=...&slug=/admin`, `/api/exit-preview`) set
  `__prerender_bypass`/`__next_preview_data` cookies that bypass authorization on later navigations. Test for a
  leaked or weak preview secret, a preview cookie settable from a subdomain or via an open redirect, and cookie
  scope/`Domain` attributes. Setting a preview cookie or activating draft mode on a production target is a state
  change — record the fixture and restore it; a preview secret is credential-use only with the engagement's approval.
- **Image optimizer**: `/_next/image?url=…&w=…&q=…` and custom loaders fetch remote URLs from the server when the URL
  matches `images.domains`/`remotePatterns`. Try internal hosts, metadata, loopback, IPv6, decimal/hex/octal IPv4
  encodings (`2130706433`, `0x7f000001`, `0177.0.0.1`), an allowed host redirecting to an internal URL, and an
  attacker host whose DNS first resolves public then internal (rebinding). A changed image or error difference is the
  signal; prove with the returned internal body or a metadata read permitted by scope, not blind timing. General
  SSRF vectors: `skill_ref('web-injection-ssrf', 'detection-vectors')`; framework response-header cache issues:
  `skill_ref('web-injection-http', 'framework-cache')`.

## NextAuth and OAuth routes

- Inspect `/api/auth/providers`, `/api/auth/session` and callback paths (`/api/auth/callback/<provider>`); check
  `state`/`nonce`/PKCE per provider, the `callbackUrl` allowlist (an open redirect on the auth origin enables
  post-login redirect to a lookalike), and whether the same JWT/session is accepted with a different issuer/audience
  across routes or services. A cookie set with `Domain=.target.tld` on the auth host is sent to every subdomain.
- Probe provider switch between login start and callback (mix-up), OAuth code replay, and ID-token `aud`/`iss`
  enforcement across routes. The flow-level tests belong to `skill_ref('web-authz', 'oauth')` and
  `skill_ref('web-authz', 'oidc')`; report the Next.js configuration that produced the decision.
- Session vs token enforcement can differ between router handlers and older API routes on the same host; replay the
  same request against both.

## Caching boundaries

- **User-bound data in a shared cache**: responses without `Cache-Control: private/no-store` or with missing identity
  in the key (cookie/authorization/tenant header unkeyed) can be served to another user. Request a personalised route
  as A, then anonymously and as B; look for `x-nextjs-cache: HIT`, `Cache-Control: public`, identical `ETag`, `Vary`
  missing `Authorization`/`Cookie`, and `Age`/`Vary` differences between authenticated and unauthenticated requests.
  Probe with your own two sessions and a unique marker, never another user's data.
- **ISR and `revalidate`**: on-demand revalidation routes (`/api/revalidate?path=…`, `revalidatePath`/`revalidateTag`
  wrappers) with a weak or absent secret, or with a `Referer`-leaked token, let a caller purge/re-generate pages; a
  stale-while-revalidate response containing user-specific fields is a cache finding. Header-smuggling or method
  variants may reach revalidation where the intended guard sits on GET only.
- **Cache Components / `use cache`**: if data is cached with closed-over user or tenant
  values, verify a second identity never receives the first's cached result. This is the same cache-oracle check as
  `skill_ref('web-error-handling', 'oracles')`.

## Validation

Record the exact request, framework/version, build ID and router/adapter/runtime, route or action ID, the acting
principal, a control from your own unprivileged session and any fixture created and removed. A fingerprint-table row,
a build artefact, or a 422 against 200 difference only hints — it does not make a finding; the finding names the principal that gained
access and what data or action it reached. A Server Action invoked outside the UI, middleware skipped while the
handler still checks, or a chunk route that answers 404 normally all need the authenticated/unauthenticated
differential to be a finding. Negative controls are recorded: patched build ignores the bypass header, the handler
independently denies, the route returns 404 where the artefact suggested it existed, the mounted sub-app enforces
the same auth. Probes that call actions or preview routes are `state-change` where they write; use a fixture and stop
at one proof.
