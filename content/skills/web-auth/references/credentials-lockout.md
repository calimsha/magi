# Credentials, Lockout & Password Policy

## Default Credentials (WSTG-ATHN-01)

Identify the software stack first (see `web-recon`), then check:
```bash
# Search "<software> default password", check vendor docs, or query a DB
# CIRT.net, SecLists Default-Credentials, DefaultCreds-cheat-sheet
```
If nothing is documented, try common fallbacks: `admin`/`password`/`12345`, blank password, the device's serial number/MAC (network hardware). If the username is unknown, try `admin`/`root`/`system` or chain into `web-identity`'s account enumeration.

**Org-generated passwords** (staff creating accounts) follow predictable patterns: a shared string (`Password1`), org name/address, day-based (`Monday123`). Hard to spot black-box; easy in gray/white-box review.

**App-generated passwords** — create several accounts with similar details in quick succession and diff the generated passwords (account creation is `state-change` per `rules/core.md` §2: raise the gate and register each account with `record_fixture` before you create it; record each self-created account with `record_cred` `test_account: true` and `fixture: "fx-N"`). Watch for: a static shared string, a hash/obfuscation of account details (`md5($username)`), a time-based algorithm, or a weak PRNG with a guessable seed.

Tools: Burp Intruder, THC-Hydra, Nikto2, Nuclei (`http/default-logins`
templates).

## Weak Lock Out Mechanism (WSTG-ATHN-02)

Objective: confirm lockout mitigates brute force without being trivially bypassable, and that CAPTCHA (if used) is not a substitute for it.

Use a disposable account you created (`record_cred` `test_account: true` and `fixture: "fx-N"`, creation is `state-change` per `rules/core.md` §2) and test incrementally so you don't burn your only test account early. Never run lockout tests against a real user's account: a lockout burst is `noise` per `rules/core.md` §2 and locking a victim out is real impact. Gate the burst (attempt count, rate) before the scaling test below:
```
1. 3 wrong attempts → correct password still works → no lockout at 3
2. 4 wrong attempts → correct password still works → no lockout at 4
3. 5 wrong attempts → correct password now fails, "account locked" → lockout at 5
4. Retry correct password at +5min, +10min → still locked → not time-based at these intervals
5. Retry at +15min → succeeds → confirms ~10-15min auto-unlock window
```
**Scaling/exponential lockout** (e.g. AWS Cognito: `2^(n-5)` seconds, capped at 15min) can look like *no* lockout, since 200 rapid failures just raise exceptions. Test with Burp Intruder's Resource Pool at 1 concurrent request / 2s delay, ~200 invalid attempts, then valid creds 3x immediately, wait 2 minutes, retry.

**CAPTCHA bypass checklist**: submit without solving via the normal UI; submit with a wrong solve; submit with no CAPTCHA field via a proxy (bypassing client-side JS); check whether the answer is readable from `alt` text, filename, or a hidden field; check whether server-side validation checks the response code or just presence; replay a previously-solved value; check whether clearing cookies resets the only-after-N-failures gate; if CAPTCHA gates a multi-step flow, skip to step 2; look for an unguarded alternate endpoint (e.g. a mobile API).

**Unlock mechanism** needs the scrutiny of password reset: a unique one-time unlock link. Remediation ladder (weakest→strongest): time-based auto-unlock → self-service email unlock → manual admin unlock → admin unlock with positive ID verification. Typical threshold: 5-10 failed attempts, 5-30 min lockout.

### Rate-limit and throttle bypass (bounded)

Applies to login, OTP, reset-request, signup and any endpoint the application claims to throttle. Proves the *control* is bypassable with a handful of requests; no real brute-force run. Use your own test account. Every burst is `noise`: state the request count and rate in the gate request. If the harness refuses a burst it opens the gate; ask for the count you need and wait, never shape traffic to slip under the harness's detection.

1. **Find the limit key and threshold** (≤ 30 requests at ≤ 2 req/s on a throwaway endpoint of the same limiter, or the login of your test account): send identical wrong-credential requests until the response changes (`429`, `Retry-After`, lock message, added delay, CAPTCHA, `X-RateLimit-*`/`RateLimit-*` headers). Record the count, the window and the signal. Hypothesize the key: client IP, username/account, session/cookie, API key/token, or a combination. If nothing changes in 30, report "no throttle observed at N requests / rate R" and stop; do not escalate volume.
2. **The limit has tripped, so the line stops** (`rules/core.md` §1: a `429`, lockout or other target block ends it). Record the threshold and signal, then `gate_request(kind="operator", next_step=<the probes below you propose, one request each per key component, the account and endpoint, and the request count>)` and follow its reply (`rules/core.md` §2); the earlier `noise` approval does not cover probing past a block. Only after the operator approves, vary one key component per probe, one request each; a `200`/normal-error response where the control had returned `429` is the signal. Always send a control (the unchanged request must still be blocked) so you are not seeing a limit that simply expired.

| Probe | Targets limiter keyed on | Notes |
|---|---|---|
| `X-Forwarded-For`, `X-Real-IP`, `X-Originating-IP`, `X-Client-IP`, `True-Client-IP`, `CF-Connecting-IP`, `Forwarded: for=` set to a new documentation-range address (192.0.2.x, 198.51.100.x, 203.0.113.x) | client IP | works only where the app/proxy trusts an inbound header it should overwrite; try one header at a time and also a list (`1.2.3.4, 5.6.7.8`) |
| new `Cookie`/session ID, new anonymous token, new device ID | session | a limiter keyed on a cookie the client may drop is not a limiter |
| username case/whitespace/Unicode variants: `Alice@x.com`, `alice@x.com `, `alice%20`, `ａlice` (only if the backend later normalizes to the same account) | username | the limiter sees a new key, authentication resolves the same account |
| path/method variants: `/login/`, `/Login`, `//login`, `/login?x=1`, `/login;x=1`, `/api/v1/login` vs `/api/v2/login`, `POST`→`PUT`/`PATCH`, HTTP/1.1 vs HTTP/2 | route | the counter keyed on the literal path string. WSTG-APIT-06 lists the same set |
| `Content-Type` swap (form ↔ JSON ↔ XML), extra/duplicate parameters, JSON array of credentials | request shape | some stacks count only one parser's body; arrays and batched forms are the multiplier |
| GraphQL batch/alias of login/OTP mutations in one HTTP request | request count | `skill_ref('web-api', 'graphql')` (Batching); the limiter counts HTTP requests, not operations |
| successful login to your *other* test account between failures | counter reset | any success from the same IP/session zeroes the failure counter |
| different endpoint serving the same function (mobile API, legacy `/auth`, SSO callback, password-change check, "forgot password" username check) | endpoint | only the web form is limited |

3. **Parallelism is a different bug**: a limiter that counts after the work completes lets a parallel burst through. Test it once, bounded to the limit + 5 requests, with the single-packet/last-byte technique in `skill_ref('web-business-logic', 'timing-race')`; the proof is "N+5 accepted where sequential stops at N".
4. **Effect proof**: show that the bypass lets attempts exceed the stated limit against *your own* account (e.g. limit 5, 12 wrong tries then a correct one is accepted as normal, no lock) rather than attempting any real account. Cite the exact header/variant and the before/after status codes.

Completion: the limit key and threshold are recorded (or "none observed to N"), each probe row has a result with its control, and any accepted bypass is reproduced twice from a freshly reset limiter (wait out the window). Remediation to cite: key the limiter on the authenticated principal and account (not on client-controllable headers), overwrite `X-Forwarded-For` at the first trusted proxy, count before work, and apply one limiter to every route reaching the same function. API-wide resource limits (`API4`): `skill_ref('web-api', 'owasp-api-top10')`.

## Weak Authentication Methods / Password Policy (WSTG-ATHN-06)

Walk the registration/change/reset forms (policy should be **consistent** across all three):
- Allowed/required character classes?
- Change frequency limits: can a user cycle through history 5x back to the original password?
- Forced periodic expiry: NIST 800-63B and NCSC recommend against it, PCI DSS may still mandate it; note the tension in the report.
- Password history depth (commonly last 8) and minimum difference from the previous password.
- Is username/name allowed as a password substring?
- Min/max length appropriate for the account's sensitivity?
- Are common passwords (`Password1`, `123456`) rejected?
- Is the "password" weaker by design (SSN, DOB, PIN) as sole credential?
