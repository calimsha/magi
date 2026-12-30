# HTTP Request Smuggling & Desync (WSTG-INPV-15)

Exploit a parsing disagreement between a frontend (proxy/LB/CDN/gateway) and backend over **where one request ends and the next begins**, on a **reused upstream connection**, so a smuggled prefix gets glued onto another user's request. HTTP/2 only to the client does not remove it. HTTP/2 downgrade variants (H2.CL / H2.TE / header-injection): `http2-smuggling.md`; Host-header trust: `host-header.md`.

**Scope warning** — smuggling corrupts or hijacks *other users'* in-flight requests, not just yours.
Timing and parser-discrepancy detection need no `state-change` gate by themselves; the
engagement's scope, rate limits and `noise` gates still apply. Prefer a timing probe,
but do not assume it cannot affect shared upstream traffic. Every exploit step — socket
poisoning, capture, response-queue poisoning, drive-by desync — needs an approved
`state-change` gate whose `next_step` names the frontend it fires through.

## The length-source model

A request's body length can be declared four ways; a desync is frontend and backend picking
**different** sources. Name the class `frontend.backend`:

- **CL** — `Content-Length`
- **TE** — `Transfer-Encoding: chunked`
- **0** — implicit zero (endpoint expects no body)
- **H2** — HTTP/2 frame length (→ `http2-smuggling.md`)

Classic pairs: **CL.TE**, **TE.CL**, **TE.TE**. Modern pairs: **CL.0**, **0.CL**, **H2.CL/H2.TE**.

## Classic CL.TE / TE.CL / TE.TE

**CL.TE** — frontend trusts `Content-Length`, backend trusts `Transfer-Encoding`:
```http
POST / HTTP/1.1
Host: victim.com
Content-Length: 30
Transfer-Encoding: chunked

0

GET /404 HTTP/1.1
Foo: x
```
Backend stops at the `0` chunk terminator; the trailing `GET /404…` buffers and prepends to the
next request the backend reads.

**TE.CL** — reverse trust; frontend chunk-parses, backend reads only `Content-Length` bytes:
```http
POST / HTTP/1.1
Host: victim.com
Content-Length: 4
Transfer-Encoding: chunked

40
GET /admin HTTP/1.1
Host: victim.com
Content-Length: 15

x=1
0

```
End with a blank line after `0` and switch off the tool's `Content-Length` update. `40` is the chunk's length in
hex (64 bytes); the smuggled `Content-Length` exceeds what is left, so the next request's first bytes complete it.

**TE.TE (obfuscation)** — both nominally support TE, but a variant makes one side ignore it (space in
the header name, duplication, non-standard separators): `Transfer-Encoding:\tchunked` /
`Transfer-Encoding: identity`.

## Detection — the parser-discrepancy probe (V-H / H-V)

Frame detection as: does a header parse **visibly** (frontend) or **hidden** (backend)?

- **H-V (hidden→visible)** — frontend ignores an obfuscated framing header the backend honors → the
  classic CL.TE/TE.CL family. Confirm with the **timing probe**: craft a request whose framing makes
  the *backend* block waiting for bytes that never arrive → a several-second delay confirms the
  backend read a header the frontend didn't. (This is safe — it stalls only your own socket.) Run the CL.TE
  probe first: the TE.CL probe sent to a CL.TE target leaves a byte on the shared connection.
- **V-H (visible→hidden)** — frontend honors a header the backend ignores → the **CL.0 / 0.CL** class.

**Response-diff probe** — send a *base* request, a *masked* variant (leading space before the header
name, a duplicate header with an invalid value, a bare-`\n` terminator), and an *alternative*
technique on the same header; a response that differs from base on exactly one variant marks a
discrepancy. Distinguish V-H vs H-V by whether the odd response is a frontend or backend error.
**Strongest signal of a live, reusable desync: cross-user response leakage** (you receive another
user's response body).

**Confirm by differential responses** (gated: the leftover reaches whoever comes next): the attack leaves
`GET /<marker-path> HTTP/1.1` and an open `Foo: x` line on the connection (TE.CL: the form above); send a normal
request at once, on a **new** connection, to the same URL and parameter names (a frontend may route by them to
another backend). Its `404` confirms. After a few misses stop: another user may be receiving the prefix.

A blocked or silent CL.TE/TE.CL probe is not a negative: try `Expect` and 0.CL below, a header
injected upstream (`crlf-splitting.md`), and `H2.0`: the CL.0 probe below over HTTP/2, where an
HTTP/1.1 hop behind the edge, even inside the CDN, ignores the body's length.

## Pipelining is not smuggling

**Assumption:** a surprising second response on a reused connection proves a desync. Most such
results split only your own client's stream from the server.

**Signal:** a CL.0 or CL.TE result that needs Repeater's single-connection group, Intruder reuse or
Turbo Intruder `requestsPerConnection>1`; a target with no visible backend.

**Test:** repeat the same bytes with connection reuse off, before reporting or going deeper. A
result that disappears is false unless one of these explains it:
- **Connection-locked smuggling:** show it with an HTTP/2 request that returns a nested HTTP/1
  response, or with partial requests.
- **Connection-state attack:** routing or a Host allow-list applied to request 1 only (below).
- **Client-side desync:** the poisoning request is one a browser `fetch()` can send.

**Proof:** an effect beyond your own stream: cache poisoning, internal headers reflected, a
frontend control bypassed.

**Not it:** two ordinary responses to two pipelined requests; a tool that reused its own socket.

## CL.0 desync

Frontend respects `Content-Length`; backend **ignores** it and treats the body as the start of the
next request — common on endpoints that never expect a body (static files, redirects, some error
pages).
```http
POST /assets/x.js HTTP/1.1
Host: victim.com
Content-Length: 25

GET /admin HTTP/1.1
X: Y
```
Backend serves `/assets/x.js`, then parses `GET /admin…` as a fresh request on the connection →
prefixed onto the next user's traffic.

## 0.CL desync

Reverse: frontend **ignores** `Content-Length` (forwards headers, forgets the body); backend expects
one. Naively this deadlocks. Weaponize with an **early-response gadget** — a backend path that replies
*before* reading the body: an nginx static file, an OS-reserved name (IIS `/con`), a server-level
redirect.
```http
GET /con HTTP/1.1
Host: victim.com
Content-Length: 20

GET / HTTP/1.1
X: yGET /<marker-path> HTTP/1.1
Host: victim.com

```
These are two requests: hide the first one's `Content-Length` from the frontend with the variant the discrepancy
probe found, and send the second once the first is answered. The backend takes 20 bytes of the second
(`GET / HTTP/1.1`, CRLF, `X: y`) as the first one's body and answers `/<marker-path>`: that answer is the proof.
Headers the frontend inserts before `X` shift the count. It is an exploit step (gated): the 20 bytes may come off
another user's request instead.

A 0.CL is usually converted into a weaponizable **CL.0 double-desync**: a first request poisons the connection
state so a second injects a prefix into the victim's traffic. When the frontend appends its own headers (client IP)
unpredictably, start the smuggled request *before* the injected-header position and use input
reflection to learn the exact header layout, then exploit reliably.

## Expect-based desync

`Expect: 100-continue` changes *when* the body is sent, and many proxies mishandle the non-100 path
(forward the headers, then forget to wait for the body) → a 0.CL desync from a **valid** header:
```http
POST /logout HTTP/1.1
Host: victim.com
Expect: 100-continue
Content-Length: 20

GET / HTTP/1.1
X: yGET /<marker-path> HTTP/1.1
Host: victim.com

```
Two requests and the same 20 bytes as for 0.CL above.
- **Obfuscated Expect** (`Expect: y 100-continue`) stays valid enough to trigger the behaviour while
  slipping past WAF regexes.
- Expect can also open a **second response-header block**, bypassing frontend header sanitization and
  leaking internal headers (deploy/account IDs).
- **Safety:** when it works, the backend takes the body from whichever request comes next, so it is an exploit
  step (gated). Detect by timing; a `417` to an invalid `Expect` only shows which hop reads it.
- **Proof:** a second response-header block, or the second request answered from its marker path. A WAF `400`,
  or a deadlock, is neither.

## Exploiting a poisoned connection

The backend appends the next request on that connection to your smuggled bytes. Leave them open one of two ways:
- an unfinished header (`Foo: x`): the next request line becomes its value and the next request's other headers,
  cookies included, apply to your smuggled path;
- your own `Content-Length`, longer than the body you send: the next request is read as body, so its headers cannot
  collide with yours (a duplicate `Host`). TE.CL allows only this one.

Every row is an exploit step: it needs the `state-change` gate. "Own" below: your own follow-up is the victim
request. "Second": a second session of yours is the victim; another user only where the gate's `next_step` says so.

| Goal | The smuggled prefix holds | How the answer is read | Gate, beyond `state-change` |
|---|---|---|---|
| Pass a frontend rule | `GET /<admin-page>` with the `Host` it asks for (`localhost`), `Content-Type: application/x-www-form-urlencoded`, `Content-Length: 10`, body `x=` | the follow-up gets the page's answer | own; an action on that page keeps its own gate |
| Read what the frontend adds (client IP, TLS, user or client-certificate headers) | a `POST` whose last parameter the response echoes (`search=`), `Content-Length` well over its body | the follow-up comes back reflected with the added headers; raise the length until complete (a timeout: too long). Then send them yourself in a smuggled request (a client-IP header as `127.0.0.1`): the frontend does not overwrite them | own |
| Capture a request | a `POST` that stores text (comment, profile) under your session, the stored parameter last | the stored text holds the next request up to its first `&`; raise the length for more | second; replaying a captured session is `cred-use` |
| Deliver reflected XSS with no link | the reflecting request with its payload, a header one included (`User-Agent`) | the follow-up receives the script | second |
| Turn an on-site redirect off-site | `GET /<folder-without-slash>` with `Host: <canary>` (Apache and IIS redirect to that host), or `GET //<canary>/<folder>` where `Location` is root-relative | the follow-up is redirected to the canary | second |
| Poison a cache | that redirect or reflection, followed at once by a request for a static file | a clean request for the file gets your answer | the key and TTL, cleanup row (`cache-poisoning.md`) |
| Cache another user's page (deception) | `GET /<private-page>` ending in an open header line | a static URL the victim loads next now returns their page: request each static file of the site to find it | second; ask for those URLs to be purged |
| Poison a cache with no connection reuse (HTTP/2 tunnel, `http2-smuggling.md`) | the outer request is a `HEAD` for a cacheable path; the tunnelled `GET`'s response reflects input unencoded, padded to at least the `HEAD`'s `Content-Length` (shorter: a timeout) | a clean request for the `HEAD`'s path returns the tunnelled body under its `text/html` | the key and TTL, cleanup row |

## Response Queue Poisoning (RQP)

A smuggled **complete** request adds an extra response to the backend's queue on a reused connection, so every subsequent user receives the *previous* user's response (mass response/session theft). Detect via cross-user response leakage.

## Connection-state attacks (no framing desync needed)

A reused connection is abusable when the frontend validates/routes only on the **first** request:
- **First-request validation** — a Host allow-list checked only on request #1; request #2 on the same
  connection reaches a forbidden vhost.
- **First-request routing** — the frontend routes *all* requests on the connection by request #1's
  Host → reach an otherwise-unreachable backend (chains with `host-header.md`).

## Pause-based desync

Some servers time out a partial request (headers sent, body withheld) but leave the connection open
for reuse; the withheld body then arrives as a **new** request (Varnish ~15s, Apache ~60s). Also
reachable **MITM-powered** by delaying the final TCP packet of a padded request (tc/NetEm) so the
pause fires.

## Browser-powered / client-side desync (CSD)

Turns a same-connection desync into a **drive-by** — no attacker-in-the-middle; the victim's own
browser sends the poisoning request. Precondition: a **CL.0-style** endpoint where the server ignores
`Content-Length`, reachable from a browser (limited header control, `fetch()`/form).
```http
POST /assets HTTP/1.1
Host: victim.com
Content-Length: 30

GET /robots.txt HTTP/1.1
X: Y
```
```javascript
// attacker page — poisons the victim's own connection pool to victim.com
fetch('https://victim.com/assets', {
  method: 'POST',
  body: "GET /robots.txt HTTP/1.1\r\nX: Y",
  credentials: 'include',
  mode: 'cors'
}).catch(() => { location = 'https://victim.com/' })   // second nav request gets the smuggled prefix
```
Gadgets: **capture** the victim's follow-up request (steal cookies/CSRF tokens into stored output);
**HEAD-method stacking** and **Host-header redirect** to land XSS; a self-propagating **desync worm**.
HTTP/2 to the origin defeats CSD.

## Impact & tooling

Impact: request hijacking, credential/response theft (RQP), access-control/WAF bypass (reach `/admin`), cache poisoning (feed `cache-poisoning.md`), and CSD drive-by XSS. Tools: Burp **HTTP Request Smuggler** (CL.TE/TE.CL/CL.0/0.CL/Expect/RQP detection via the timing + base/masked/alternative triad), **Turbo Intruder** (single-packet attack + custom framing), `smuggler` (legacy script; verify it runs). TE.0, chunk-terminator/extension, trailer and HTTP/2 CONNECT/HTTP/3 variants and the lab-only proof rules: `desync-parsing-quirks.md`. Remediation to recommend: HTTP/2 **upstream** end to end, including every intermediary and cache tier; where HTTP/1.1 remains, disable upstream connection reuse, enable strict request validation/normalisation and the vendor's desync-mitigation mode, and reject a body on GET/HEAD/OPTIONS. Which hop is HTTP/1.1 is observed, not inferred.

## Next steps

- Restricted path reached or WAF bypass → `skill_ref('web-authz', 'access-control')` (or `skill_ref('web-api', 'recon')` when it is an internal API) for what the reached path exposes, and, with equal weight, `skill_ref('web-config', 'infra-proxy')` for the proxy/CDN gap behind the desync.
- Smuggling feeds a shared cache → `references/cache-poisoning.md` (its buster, gate and cleanup rule applies).
- Drive-by (CSD) desync lands XSS → `skill_ref('web-client-side', 'xss-html-css')` for the sink's XSS handling.
- Session or token captured → `skill_ref('web-session', 'tokens-hsts')` for reuse and token checks. Replaying it is a `cred-use` gate: its `next_step` says the session belongs to a third-party user, so the operator decides informed. Record the value with `record_cred` against an `evidence/` reference, never inline in notes or hand-backs.
- Frontend and backend product with exact version identified → the `cve` helper (`cve-research`): the handler gives it the exact product/version and where it was read; other roles record the fingerprint and hand it back.
- HTTP/2 frontend → `references/http2-smuggling.md`; weak trust in `Host`/forwarded headers → `references/host-header.md`.
- No desync found → record which variants and framings were tried against which frontend and backend, as a narrow negative, never "not vulnerable".
