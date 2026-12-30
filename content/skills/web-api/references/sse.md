# Server-Sent Events (EventSource) Testing

SSE is a long-lived `GET` returning `Content-Type: text/event-stream`; the browser's `EventSource` reconnects automatically. Authorization is checked once at connect while the stream pushes events for minutes or days, so the flaws are stale or too-broad subscriptions. Confirm scope before running anything active; bound every stream curl with `-m`.

## 1. Discover

- Source/bundle: `grep -rnE "new EventSource\(|EventSource\(|text/event-stream|fetchEventSource|@microsoft/fetch-event-source" <bundle>`;
  the last two are fetch-based clients that **can** send an `Authorization` header.
- Traffic: responses with `Content-Type: text/event-stream`, requests with
  `Accept: text/event-stream`, `Last-Event-ID` request header, `data:`/`event:`/`id:`/`retry:` lines.
- Typical paths (hints only, confirm via traffic): `/events`, `/stream`, `/sse`, `/notifications`,
  `/api/**/subscribe`.

## 2. Authentication on the stream

`EventSource(url, {withCredentials})` cannot set custom headers (the constructor takes only a URL and
`withCredentials`), so apps pick one of:

| Pattern | Test |
|---|---|
| Cookie (`withCredentials: true` or same-origin) | Open with no cookie → expect 401/403 (not 200 + empty stream). Cross-origin: see §5. |
| Token in the URL (`?token=`, `?access_token=`, `?jwt=`) | The token lands in access logs, `Referer`, browser history and proxy logs — record it as exposure. Check lifetime and scope: is it the long-lived API token or a short, stream-only ticket? Replay a captured URL after logout. |
| One-time ticket (`POST /ticket` → `?ticket=`) | Reuse the ticket twice, after expiry, and for a different user's stream. |
| Fetch-based client with `Authorization` | Ordinary bearer tests. |

Negative control for every pattern: an unauthenticated and a garbage-token connect must return a non-200 (browsers fail the connection on any non-200 or non-`text/event-stream` response). A 200 with `text/event-stream` and keep-alive comments only is a finding only if events for a real subject then arrive.

```bash
curl -sN -m 15 -H 'Accept: text/event-stream' -H "Cookie: $SESS_A" 'https://<TARGET>/events?channel=<A_CHANNEL>'
curl -sN -m 15 -H 'Accept: text/event-stream' -o /dev/null -w '%{http_code} %{content_type}\n' 'https://<TARGET>/events?channel=<A_CHANNEL>'
```

## 3. Per-event and per-channel authorization

Use **two owned accounts, A and B, in different tenants**, each doing a distinguishable action
(rename an owned object to a canary string) while a stream is open.

1. **Subscription object swap (BOLA):** connect as A with B's channel/room/tenant/user id in the query
   or path (`?tenant=`, `?user_id=`, `?topic=`). Events for B arriving on A's stream = finding.
2. **Wildcard/global topics:** try `*`, empty, `all`, a parent topic. Check the first events for others'
   data.
3. **Cross-tenant fan-out:** with A and B both connected to the *same default* endpoint, trigger a canary
   action as B; A's stream must not show it. Evidence is the canary string in A's capture and B's
   action timestamp.
4. **Replay via `Last-Event-ID`:** the client resends the last id on reconnect. Send
   `Last-Event-ID: 0` (or an id from B's stream) as A; a backlog replay containing others' events
   is a finding. Negative control: same request without the header yields only live events.
5. **Authorization revocation:** with a stream open, log out, change role, or remove A from the
   tenant, then trigger an event A should no longer see. Events still delivered after the
   session ended = finding (auth is only checked at connect). Record the revoke time and the
   first post-revoke event.
6. **Field-level:** compare an event's JSON against the object API for the same object; events often
   carry the whole row, including fields the REST response masks (`references/authorization.md` BOPLA).

## 4. Cache, proxy and buffering exposure

- Response headers: expect `Cache-Control: no-cache`/`no-store`. A shared CDN/reverse proxy caching a per-user stream, or a missing `Vary: Cookie`/`Authorization`, can serve one user's stream to another. Test: fetch the stream with A's cookie, then with B's cookie/no cookie via the same URL and compare; also `Age`/`X-Cache` headers.
- Proxies that buffer (nginx default `proxy_buffering`, some WAFs) delay events: not a finding unless the delay exceeds revocation windows (§3.5).
- Compression/transform proxies altering `text/event-stream` are noise; report only if sensitive events are cached beyond the session.

## 5. Cross-origin reads and CORS

An attacker page reads a victim's stream only when the stream response allows it. Probe with the
`Origin` the browser would send:

```bash
curl -sN -m 10 -D - -o /dev/null -H 'Accept: text/event-stream' \
  -H 'Origin: https://canary.invalid' -H "Cookie: $SESS_A" 'https://<TARGET>/events'
```
`Access-Control-Allow-Origin: https://canary.invalid` (reflected) **and**
`Access-Control-Allow-Credentials: true` means a hostile site can open
`new EventSource(url, {withCredentials:true})` and read the victim's live events. `*` with credentials is rejected
by browsers, so that is not exploitable. Also try `Origin: null` and a suffix/prefix variant of the
target's own origin. Header evidence is sufficient proof; build no hosted attacker page unless asked. Without CORS headers, cross-origin reads fail, but a cookie-authenticated stream with `SameSite=None` is still drivable cross-site for side effects only. CORS depth: `web-client-side`.

## 6. DoS boundaries (noise-gated)

Connection and per-user stream limits are legitimate checks but loud. Gate: scope explicitly
allows availability testing, off-hours/owned instance, and you stop at the first sign of
degradation.

- Open **at most a handful (≤5)** authenticated streams from one account and observe whether a cap
  (429/503/oldest evicted) exists. Report an absent cap as informational, not exploitation.
- Many open SSE streams per host starve a browser's HTTP/1.1 connection limit: a client-side design note (verify); do not reproduce it against production.
- Do **not** flood unauthenticated connects, hold hundreds of sockets or loop reconnects;
  `rules/core.md` §4 applies. Server-side resource exhaustion beyond this is `references/owasp-api-top10.md` (API4)
  and requires explicit approval.

## 7. Evidence and completion

Evidence per endpoint: connect request/response headers, ≤15 s capture of the events, the two
principals, the canary string and timestamps for cross-tenant and revocation tests, and the CORS
header block. Complete when every stream endpoint has: unauthenticated and bad-token result,
token-location verdict (cookie/URL/ticket), subscription swap, cross-tenant canary, `Last-Event-ID`
replay, post-revoke delivery, CORS verdict, and cache/`Vary` verdict recorded — each with its
negative control.

Cleanup: close all `curl -m` streams (they self-terminate), revert renamed canary objects, delete captures with
real user data.

## Next steps

Object/field-level authz depth: `references/authorization.md`. WebSocket analogues and CORS depth:
`skill_ref('web-client-side', 'messaging-storage')`. Token-in-URL and session lifetime: `web-session`.
