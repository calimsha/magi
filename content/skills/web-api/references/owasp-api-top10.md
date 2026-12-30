# OWASP API Security Top 10 (2023) Routing, and API4 / API6 / API9 / API10

Maps an API finding or checklist row to the skill that tests it, and covers the four classes no other reference does: API4, API6, API9, API10. Pinned revision: OWASP API Security Top 10, 2023. WSTG equivalents are `WSTG-APIT-01` to `-10` and `-99` (pin: `skill_ref('web-methodology', 'reporting-and-standards')`).

## Routing table

| 2023 item | Where tested |
|---|---|
| API1 Broken Object Level Authorization | `references/authorization.md` (BOLA, APIT-02); gRPC and GraphQL variants in their references |
| API2 Broken Authentication | `skill_ref('web-auth', 'credentials-lockout')`, `skill_ref('web-auth', 'cache-mfa')`, `skill_ref('web-session', 'tokens-hsts')` (JWT/token validation, APIT-05) |
| API3 Broken Object Property Level Authorization | `references/authorization.md` (excessive data exposure APIT-03, mass assignment APIT-07; write-side `skill_ref('web-injection-other', 'object-data-injection')`) |
| API4 Unrestricted Resource Consumption | below (APIT-06); bounded rate-limit bypass `skill_ref('web-auth', 'credentials-lockout')` |
| API5 Broken Function Level Authorization | `references/authorization.md` (BFLA, APIT-04) |
| API6 Unrestricted Access to Sensitive Business Flows | below; `skill_ref('web-business-logic', 'limits-workflow')`, `skill_ref('web-business-logic', 'payment-checkout')` |
| API7 Server Side Request Forgery | `skill_ref('web-injection-ssrf', 'detection-vectors')` |
| API8 Security Misconfiguration | `skill_ref('web-config', 'methods-headers')` (CORS, headers, TLS), `skill_ref('web-config', 'framework-debug-php-java')` (debug/management endpoints), `skill_ref('web-crypto', 'transport')` |
| API9 Improper Inventory Management | below |
| API10 Unsafe Consumption of APIs | below (APIT-09 inbound webhooks) |

## API4: Unrestricted Resource Consumption (WSTG-APIT-06)

Goal: show which resource limits are missing using **single, bounded requests**, never load. Real exhaustion tests degrade the service for others: they need the operator's approval (`noise`) and an agreed window or a staging copy. A raised limit for one request is the evidence.

1. **Observe the declared controls**: rate-limit headers (`RateLimit`, `RateLimit-Policy`, legacy `X-RateLimit-*`, `Retry-After`), documented quotas, the `429` behaviour. Treat their absence as "not advertised", not "not enforced". Bypass probes (identity rotation, path variants, method/content-type swaps) and the bounded procedure: `skill_ref('web-auth', 'credentials-lockout')` (Rate-limit and throttle bypass).
2. **Pagination and size parameters**: on a list endpoint step `limit`/`page_size`/`per_page`/`first` through 10, 100, 1000, 10000 and stop at the first value the server clamps or errors on; record the cap. A server that returns 10 000 rows (or a time of seconds) for one request has no ceiling. Also try `limit=-1`, `limit=0`, huge `offset`, and `limit[]=` forms.
3. **Bulk/batch operations**: send arrays of 1, 10, 100 items to batch endpoints (`/bulk`, `/batch`, import, JSON array bodies, GraphQL batching and aliases); the server must bound item count and total payload.
4. **Expensive operations**: search with leading wildcards or regex fields, sort on unindexed fields, export/report/PDF/thumbnail generation, `expand`/`include` parameters that join many relations, date ranges spanning years. Measure the response time and size of *one* request against a small-range control; scale only until the effect is visible (e.g. 2x, 10x time), not until the service struggles.
5. **Body and upload limits**: increase body size stepwise (1 KB, 100 KB, 1 MB, then the documented limit + 1) and file counts; the server should answer `413`. Do not send multi-gigabyte bodies. Nested JSON depth and a large array of tiny objects test parser limits: 100 levels is enough to observe whether a limit exists.
6. **Cost-bearing actions**: endpoints that send SMS/email, call paid third-party APIs, create cloud resources or run jobs. Test with your own recipient, a single request, and compare the vendor-side charge model; the finding is "no per-account/per-identity ceiling", demonstrated by the absence of any throttle signal after the bounded count you were cleared for (state the count).
7. **GraphQL**: depth, breadth, aliases, batching, introspection cost: `references/graphql.md` (query-cost section). Minimal proofs only.

Done when each of items 2-6 has a recorded cap or "none up to X". Remediation to cite: server-side maximums on page size, batch size, body size and query cost; per-principal quotas with `429` + `Retry-After`; timeouts; separate limits for cost-bearing actions.

## API6: Unrestricted Access to Sensitive Business Flows

The *flow* (purchase, reservation, signup, referral reward, coupon issue, post, ticket booking, password reset, invite) has business value an attacker extracts by doing it too often, too fast or in bulk.

1. **Name the flows and their abuse model** with the owner's help: which one is scarce (stock, tickets, slots), monetizable (referral credit, promo), or damaging in bulk (spam, scraping, enumeration). Rank by money or harm, and test the top few.
2. **Look for the intended friction**: per-account limits, per-device/IP limits, CAPTCHA/attestation, step-up, cooldowns, human-speed delays, unique-per-person checks (phone, payment instrument). Note which are client-enforced only.
3. **Repeat the flow with test fixtures, bounded**: against a sandbox or fixture items, run the flow N times past the stated per-person limit (N small: limit+3), then through a second tester account/device to see whether the limit is per person or per account. A flow that completes beyond its stated limit without friction is the finding. Never buy, reserve or claim real scarce stock; use a test SKU or refundable item and clean up (`rules/core.md` §2 fixtures).
4. **Parallel and multi-endpoint variants** (limit overrun, double-spend of a one-time reward): `skill_ref('web-business-logic', 'timing-race')`.
5. **Automation tolerance**: is the same flow reachable with a bare HTTP client and no browser (no JS challenge, no device attestation)? Record the minimal client that works.

Done when the top flows each have: the control observed, the bounded repetition result, and the cleanup performed.

## API9: Improper Inventory Management

The test is a diff between what is *documented* and what is *live*.

1. **Build the inventory** (`references/recon.md`): hosts (`api`, `api-v1`, `api-dev`, `staging`, `sandbox`, `internal`, `mobile`, `partner` subdomains from CT logs/DNS), version prefixes (`/v1`, `/v2`, `/v0`, `/api/beta`, `/internal`, `/legacy`), documentation URLs, API gateway route listings, mobile app and JS-embedded endpoints, Wayback/`gau` history. One row per endpoint: host, version, documented (y/n), auth required, rate limited, fields returned, last evidence.
2. **Probe twins**: for each current endpoint, request the same call on every older version/host with the same token. Compare auth enforcement, rate-limit headers, response fields (older versions often return more) and error verbosity. Look at `Deprecation`/`Sunset` (RFC 8594) headers: a documented sunset date that has passed on a still-live endpoint is itself the evidence.
3. **Rerun the authorization tests on the oldest live twin**: BOLA/BFLA/mass assignment (`references/authorization.md`) rather than assuming parity with the current version.
4. **Non-production data**: staging/sandbox hosts holding production-shaped or real data, or sharing credentials/JWT keys with production (a token from one accepted by the other: `skill_ref('web-session', 'tokens-hsts')`, `iss`/`aud` tests).
5. **Debug and management routes** exposed through the API gateway: `skill_ref('web-config', 'framework-debug-php-java')`.

Done when every live host/version/endpoint has a row and each undocumented or deprecated row has the authorization and exposure results of its current twin. Report "shadow/zombie API" findings with the diff table as evidence.

## API10: Unsafe Consumption of APIs

The target trusts data from other services more than from users: third-party APIs it calls, webhooks it receives, partner feeds, URLs it follows. Use **only tester-owned upstreams and synthetic events**; never send forged events into another customer's tenant.

1. **Inbound webhooks (WSTG-APIT-09)**: inventory receivers (`/webhooks/*`, `/hooks/`, `/callbacks/`), capture a genuine delivery to your own integration, then test sender authentication (no signature, empty/wrong signature, one byte of the raw body changed, signature over re-serialized JSON, weaker legacy signature header accepted when a stronger one exists, stale timestamp), tenant binding (swap a tenant/shop/project ID in A's event to B's while keeping A's signature material), replay/idempotency (same delivery twice, same ID with different payload, concurrent duplicates) and lifecycle (event accepted after integration removed or secret rotated). Verification must run over the exact raw bytes received.
2. **Callback and URL fields the server fetches** (webhook target URL, avatar/import URL, OAuth `jwks_uri`, JWT `jku`): server-side request forgery, redirect following and DNS rebinding belong to `skill_ref('web-injection-ssrf', 'filter-bypass')`; here record *what the consumer does with the response*: follows redirects to internal hosts, accepts any content type, has no size/time limit, ignores TLS errors.
3. **Upstream response trust**: stand up a tester-controlled upstream (or use the integration's sandbox) and return crafted responses to your own account's data: oversized body, wrong types (`"id": {"$gt":""}`), markup/script in text fields stored and rendered later (stored XSS through an integration), SQL/NoSQL/template metacharacters in fields later used in queries, unexpected redirect to a loopback or link-local address. The consumer must validate schema, size and content, not assume the provider is benign.
4. **Credential and transport hygiene**: outbound calls with verification disabled (observe via your upstream presenting a self-signed certificate; a successful call is the finding), secrets sent to redirect targets, third-party API keys in responses or client code.
5. **Failure handling**: upstream timeouts and errors that fail open (treating "provider unreachable" as "approved").

Done when each integration/webhook has results for authentication, tenant binding, replay and upstream-response handling, with the control (a valid synthetic event/response) accepted exactly once. Remediation to cite: authenticate every inbound webhook with a per-tenant secret and HMAC over the raw body, constant-time compare, signed timestamp and delivery ID, tenant context derived from the verified credential, idempotent handlers bound to payload; treat third-party data as untrusted input with schema validation and limits.
