# Process Timing & Race Conditions

## Process Timing (WSTG-BUSL-04)

Objective: timing can leak information or create an exploitable transaction window, as a *business logic* leak (revealing outcomes, or letting a user stall a time-bound transaction indefinitely); username-enumeration timing lives in `web-identity`.

**Outcome prediction**: a slot machine takes measurably longer to process a transaction before a large payout; a player bets minimum until noticing the delay, then switches to max bet.

**Held-resource abuse**: a ticketing site locks a selected seat pending payment. Does the lock expire? Does repeatedly selecting seats without checkout make them permanently unavailable (inventory-lock DoS), or does the system release them (modern vendors cap this at ~5 minutes)?

**Price-lock abuse**: a metals/crypto store quotes a price at order start; freeze the request in a proxy until the market moves, then release it to complete at the stale quoted price.

Test method: map time-dependent processes (a completion window, or execution-time gaps between two processes), automate requests against them (scripted, not manual: timing precision matters) and diff behavior across delay values.

## Race Conditions

Objective: exploit a time-of-check-to-time-of-use (TOCTOU) gap by firing multiple requests at the same state-dependent operation close enough together that the server processes them concurrently: the check (balance, stock, single-use token) passes for *every* request because none has committed its effect yet. Covers any limit overrun: redeeming a single-use code repeatedly, withdrawing beyond a balance, voting twice, claiming a one-per-user item repeatedly.

**Rate-limit bypass via parallelization** — if the limiter's check-then-increment isn't atomic, a simultaneous burst races past the limit before any counter update is visible.

**HTTP/1.1 last-byte synchronization** — over kept-alive HTTP/1.1 connections, send every byte of each request except the last, hold them all open, then release the final bytes together; this collapses network jitter.

**HTTP/2 single-packet attack** — multiple requests in one TCP packet arrive essentially simultaneously by construction; more reliable where HTTP/2 is supported, and the mechanism of Turbo Intruder's race templates.

**Turbo Intruder** — its `race-single-packet-attack.py` template sends N duplicate requests via the single-packet technique and reports response-code/length differences across the batch.

Test method: identify a state-dependent operation with a real limit (balance check, single-use flag, inventory count), fire a burst of identical concurrent requests, then check whether the limit held across the batch or only per request. Payment-specific instance: `references/payment-checkout.md`.

### Race methodology (bounded)

A race is *proven by effect*, not by every response saying `200`: read the state before, fire, read after, and compare against the intended limit (`skill_ref('web-methodology', 'effect-proofs')`, read-change-read). It is a `state-change` on a fixture of yours (a coupon, balance, invite or limited item you created and registered, with stated cleanup); the burst is small and declared in the gate request.

**Procedure.**
1. **Pick a limit you own**: a single-use code, a balance of 10 with a 10-unit action, a 1-per-user claim, a free-trial flag, an MFA code, a pending email-change link. Record the intended maximum (1) and the state-readout request.
2. **Baseline sequentially**: two requests one after another; the second must be refused. If it is not, the bug is not a race: report it as a plain limit failure.
3. **Fire a burst of the limit plus a few** (e.g. 5-10 requests for a limit of 1; hundreds only as in "Past one packet" below) with synchronization that fits the protocol:
   - HTTP/2 **single-packet attack**: the requests' final frames are withheld, then sent in one TCP packet so arrival jitter is removed. One packet carries roughly 20-30 small requests; further packets are not aligned with the first. A client of your own withholds, for a request with no body, an empty DATA frame carrying END_STREAM, and for one with a body its last byte (not the whole body: some servers complete a request on `Content-Length`), then sends a ping just before the release so the first final frame does not leave in a packet of its own; Burp and Turbo Intruder do this for you. In Burp Repeater (2023.9 and later), put the requests in a tab group and use *Send group in parallel* (single-packet over HTTP/2, last-byte synchronization over HTTP/1.1). In Turbo Intruder use the `race-single-packet-attack.py` template: `engine = RequestEngine(..., engine=Engine.BURP2)`, queue each request with `gate='race1'`, then `engine.openGate('race1')`.
   - HTTP/3, where the host offers it, groups tighter than one packet (single datagram, blocked QPACK streams): `skill_ref('web-injection-http', 'desync-parsing-quirks')`, "HTTP/3 downgrade and races".
   - HTTP/1.1 **last-byte synchronization**: hold the final byte of each request on separate connections and release together (the Turbo Intruder HTTP/1 gate template).
   - **Connection warming**: the first request on a fresh connection can be slower than later ones because of front-end setup. Send an inconsequential request (`GET /`) first on the same connection (Repeater: *Send group in sequence over a single connection*, then the parallel send), so the burst does not straddle a warm-up delay.
4. **Read the state back** and count effects: the code applied N times, the balance below zero, N rows created, N emails sent. The proof is "limit 1, effects N" with the before and after readouts, repeated on a freshly reset fixture to show it is not luck (races are probabilistic; report the hit rate, e.g. 3 of 5 attempts).
5. **Cleanup**: reverse or void each extra effect through the product, delete the fixture, and note anything irreversible (sent mail, issued credit) for the owner.

### Past one packet: first-sequence sync

**Assumption:** one packet's 20-30 requests are all that can land together, so a guess space under an attempt cap is out
of reach. TCP hands data to the server in sequence order: IP-fragment large segments, send every one except the segment
with the first sequence number, then send that one, and everything behind it is released at once.

**Signal:** a PIN, code or coupon cap that a 20-30 burst already beats, where the impact depends on how many attempts fit;
an HTTP/2 server with a generous stream limit (Apache about 100 and nginx about 128 per connection, Node far more).

**Test:** only when the small burst has not already proved the point. This is a `noise` and `state-change` request naming
the attempt count, on your own account's code. It needs raw sockets, RST suppression and the published PoC
(`Ry0taK/first-sequence-sync`, plaintext HTTP/2 only), operator-provisioned: hand back the prerequisite if absent.

**Proof:** attempts far beyond the cap processed in one window on your account, with the sequential control refusing.

**Not it:** no limit at all (show that sequentially); a server that serializes per account. Behind a proxy that
terminates the connection the alignment is proven only up to the proxy: read the effect, do not assume it.

**Variants beyond a single endpoint.**
- **Session and lock effects**: some stacks serialize requests that share a session (PHP file-based sessions lock per `PHPSESSID`). A burst on one session may never overlap; use separate sessions of the same tester account (log in several times) when the race is per-account, and check the lock explains a negative result before concluding "not vulnerable".
- **Multi-endpoint races**: two different requests whose combined effect breaks an invariant, for example *add item to basket* against *submit payment*, *change email* against *confirm old email*, *revoke a role* against *use the privilege*, *delete a resource* against *use it*. Align them: warm both connections, and delay the faster endpoint by padding it (extra headers/parameters, larger body) or by sending a few dummy requests first so the server's own rate/resource limit shifts its processing time. Treat the observed order of effects as the evidence.
- **Partial construction (sub-states)**: an object created in two steps exposes a window in which a field is unset. Race a request that reads or uses the new object against its completion, passing a null-like value for the missing field (an empty parameter, `[]`, `null`, a missing key) where the application compares it with the unset value.
- **Time-derived values**: tokens, IDs or reset links seeded from a timestamp can collide when two requests land in the same tick; request tokens for two of your own accounts in one packet and compare them.
- **Permission and session state**: log-in plus privileged action, MFA code submission (one code used by several parallel requests, `skill_ref('web-auth', 'cache-mfa')`), and email-change confirmation (`skill_ref('web-identity', 'provisioning')`).
- **Rate-limit counters**: burst of limit + 5 failed attempts (own account) to show check-then-increment is not atomic: `skill_ref('web-auth', 'credentials-lockout')`.

**False positives and controls.** All responses succeed but only one effect persists (a database constraint absorbed the duplicates: no finding); response-code differences caused by network ordering without a state change; duplicate effects caused by retries or idempotency keys you also sent; a limit enforced per-connection that your single connection hid. Always show the sequential control and the post-burst state readout side by side.

**Completion.** The limit, the sequential control, the burst size and method, the before/after state, the hit rate over at least three fresh attempts and the cleanup performed are recorded. Report the invariant that broke (not "race condition exists"), its business impact, and the remediation: make the check-and-update atomic (single conditional `UPDATE ... WHERE balance >= x`, unique constraints, row locks or transactions at the right isolation level), and enforce one-time artifacts by an atomic consume operation.
