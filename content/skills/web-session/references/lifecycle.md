# Session Lifecycle — Schema, Logout, Timeout, Concurrency

## Session Management Schema Analysis (WSTG-SESS-01)

Determine whether session tokens (cookies, SessionID, hidden fields) are unpredictable, tamper-resistant, and properly scoped — attack pattern is collect → reverse-engineer → forge.

**Collection**: map every cookie the app sets — which page sets it, its domain/value/attributes, which parts of the app require it, and what happens if it's removed or altered.

**Structure & information leakage**: is the token cleartext (e.g. `192.168.100.1:owaspuser:password:15:58`) or encoded? Compare against hex/Base64/MD5 forms of a guessed structure to identify the encoding; once format and obfuscation are known, brute-forcing becomes tractable. Hybrid tokens embed cleartext (IP, user ID) beside an encoded portion: `owaspuser:192.168.100.1:a7656fafe94dae72b1e1487670148412`.

**Predictability/randomness**: gather many samples under controlled conditions (same login parameters, tight time window; even 50ms quantization can hide a time-based component) and look for incremental or periodic patterns. Elements that correlate with elapsed time indicate clock seeding rather than a CSPRNG.

**GUID/UUID version identification** — the version nibble (13th hex digit): v1 embeds a timestamp and the generating machine's MAC (reconstructible given a rough time window); v4 is the only variant expected from a CSPRNG. A session/reset token built from v1 (or deterministic v3/v5) is a finding however random it looks.

**MongoDB ObjectId** — 12 bytes: 4-byte Unix timestamp, 5-byte random/machine value, 3-byte counter. Timestamp and counter are predictable from a coarse time window and a couple of samples; an ObjectId used as a session token, reset token, or capability URL identifier is insecurely random.

**PHP `uniqid()`** — current time in microseconds by default (`more_entropy` off); the output space for a narrow time window is brute-forceable, and `more_entropy` bits are still time-seeded.

**PHP `mt_rand()` / Mersenne Twister** — not cryptographically secure; given enough observed outputs (or the seed, sometimes just `time()`/`microtime()` or a PID-based value) the state is recoverable and later outputs are predictable. `php_mt_seed` brute-forces the seed from a few outputs.

**Reverse-engineering a custom/unknown algorithm**: collect many samples under repeatable conditions (same account, same action, minimal time between requests), diff consecutive samples for linear/incremental relationships, correlate embedded timestamps against request time, and check whether the value decodes under Base64/hex/URL-encoding. Many "random-looking" tokens encode predictable fields (user ID, timestamp, sequence number); compare tokens issued for accounts with known, controllable attributes.

**Brute-force feasibility**: token space vs. validity window; a long token with short validity beats a short token with long validity.

**Gray-box baseline**: CSPRNG-generated (not a linear function of IP or similar), ≥50 characters, defined timeout, `Secure`+`HttpOnly` (WSTG-SESS-02), non-persistent storage where appropriate.

Tools: ZAP's session token analysis, Burp Sequencer (statistical
randomness testing built in).

### Time-ordered identifiers as secrets: bracket the victim's token

**Assumption:** a long opaque token cannot be guessed. A version 1 UUID is a clock reading plus a clock sequence and node that repeat from one request to the next, so two tokens of yours bound any token issued between them.

**Signal:** a reset, invitation, verification or magic-link token with version nibble `1`, or an ObjectId or timestamp-plus-counter shape.

**Test** (three accounts of yours; B plays the victim): request tokens for A, B and C back to back. Decode the times (a v1 UUID counts 100 ns ticks since 1582-10-15; 12219292800 s separate that from the Unix epoch) and compare clock sequence and node. B's time falling between A's and C's on the same node shows the weakness without a single guess. The candidates are the ticks between A and C times the (sequence, node) pairs seen; several servers multiply them. Count before sending any: trying them is online guessing, `noise` (`rules/core.md` §2), so raise the gate with the count and rate, and aim only at B. The `Lupin-Holmes/sandwich` tool lists candidates for `ffuf`.

**Proof:** a generated candidate resets B's password.

**Not it:** v4 or v7 values; signed tokens; an expiry too short to try the candidates.

**Siblings:** ObjectId, `uniqid()`, timestamp-seeded generators.

## Logout Functionality (WSTG-SESS-06)

Confirm logout actually kills the session server-side, not just the client-side cookie.

**UI checks**: logout control present and reachable without scrolling on every page — a hard-to-find logout button is itself a minor finding.

**Server-side termination test**:
```
1. Note session cookie value.
2. Log out.
3. Browser-back to a page that requires auth — force a hard reload (not
   cached). If protected content still renders, logout didn't propagate.
4. If logout issued a NEW cookie value, manually restore the OLD value
   and retry a protected request. If the old value still works, the
   server never actually invalidated it server-side — client just forgot it.
```
Correct behavior: redirect to public/login area, and old session
identifiers rejected outright even if replayed.

**SSO/Single-Sign-Off**: logging out of the app should also (or at least
correctly interact with) the central SSO session — test whether returning
to the SSO portal offers silent re-login (SSO session still alive =
partial logout), and separately whether logging out **of the SSO
provider** actually kills the app-level session too.

**Cross-device single-artifact risk** — determine
whether the *entire* authenticated state hinges on one replayable artifact:
```
1. Log in on Device 1, capture every auth-related cookie/header/token issued.
2. Hit a protected endpoint, removing each captured artifact one at a
   time — find which single one is actually load-bearing for the 200 OK.
3. Copy just that one artifact to a second browser/device, paste it in,
   hit the same protected endpoint with zero credential entry.
4. If Device 2 gets in — log out on Device 1, then retry on Device 2.
```
If Device 2 still works after Device 1's logout, the SSO ecosystem does no server-side revocation on that artifact: MFA and logout are bypassed for the artifact's remaining lifetime (sometimes 8+ hours). High severity.

## Session Timeout (WSTG-SESS-07)

Confirm idle sessions actually expire **server-side**, and that no client-controlled value can prolong that.

Test the same way as logout (WSTG-SESS-06) but wait out the idle window instead of clicking logout. Determine whether the timeout is server-enforced or client-influenced: if the session cookie itself carries a timestamp/expiry (and isn't cryptographically protected against tampering), try modifying that timestamp forward and see if the session survives past the real intended window. Correct implementation invokes a real server-side invalidation call (`HttpSession.invalidate()` in Java, `Session.abandon()` in .NET) — merely clearing the browser cookie without this is insufficient (captured pre-clear cookie replay). Sane defaults: ~15 min for high-sensitivity apps (banking), up to an hour+ for low-sensitivity/long-form-input contexts (wikis/forums) — calibrate severity to what the app actually protects.

## Concurrent Sessions (WSTG-SESS-11)

Determine whether concurrent-session behavior matches the app's security requirements; concurrency is acceptable only as an intentional decision with matching controls.

```
1. Log in, capture the session token.
2. Log in again (same account) repeatedly (e.g. 100x) from separate
   contexts (private browsing / multi-account containers help isolate).
3. Go back to the very FIRST token issued and try using it again.
   Still valid despite many subsequent logins? → no session-limiting at all.
```
Extended variants if in scope: multiple sessions from the same IP (baseline), from different IPs, and — the strongest signal — from geographically implausible IPs in a short window (e.g. login from US, second login from another continent 5 minutes later), an impossible-travel indicator regardless of whether concurrency is "allowed" by design.

If concurrency is intentional, expect a session UI allowing termination of active sessions, new-login notifications, and IP tracking/anomaly flagging. If not intended, the finding is the absence of any session cap or invalidation of prior sessions on new login.

## Next steps

- A predicted or forged token that yields another account's session, or an elevated role → `skill_ref('web-authz', 'access-control')` for what that identity can reach.
