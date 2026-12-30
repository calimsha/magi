# Browser Cache & Multi-Factor Authentication

## Browser Cache Weaknesses (WSTG-ATHN-05)

Objective: confirm sensitive data doesn't persist in browser history/disk
cache after logout.

```bash
# 1. Log in, view a page with sensitive data, log out
# 2. Press Back — is the sensitive page still rendered from cache?
curl -s -D- https://<TARGET>/account/dashboard | grep -i cache-control
```
Correct behavior: `Cache-Control: no-store` on every page containing sensitive data (financial info, PII, session-bound content); with `no-store`, `must-revalidate`/`max-age`/`Expires` are redundant on modern browsers. Without it the response sits in the browser's disk cache, recoverable after logout:
```
Firefox:  ~/.cache/mozilla/firefox/  or  %LOCALAPPDATA%\Mozilla\Firefox\Profiles\<id>\Cache2\
Chrome:   %LOCALAPPDATA%\Google\Chrome\User Data\Default\Cache  or  ~/.cache/google-chrome
```
Also check mobile-emulated sessions separately (Chrome Device Mode / Firefox Responsive Design Mode, or a mobile User-Agent); caching directives can differ.

## Multi-Factor Authentication (WSTG-ATHN-10)

Objective: confirm every path to authenticated access consistently
enforces MFA, and that the second factor itself resists brute force.

MFA = at least two *different* factor categories (know/have/are, or location); password + PIN is 2SV, not MFA.

**Enforcement-consistency bypass** — enumerate every login path (main form, security-critical settings pages, federated/SSO login, mobile-app API endpoints, any legacy/debug auth path) and confirm MFA is required on *all* of them; a path that skips it is a full bypass. If auth is multi-step, try completing step 1 (password) then force-browsing straight to the post-auth app or hitting the API directly, skipping step 2 (OTP). For OIDC custom-policy providers (e.g. Azure B2C), try tampering the flow/policy name itself — e.g. `B2C_1_SignInWithMFA` → `B2C_1_SignIn`/`B2C_1_SignInWithoutMFA`.

**Intentional-bypass backdoors** worth probing: IP-based MFA exemption (spoofable via `X-Forwarded-For` if trusted blindly), a magic header (`X-Debug`), or a hardcoded break-glass account. **Local/federated account confusion** — if MFA is only enforced on locally-created accounts and an attacker can register/link a federated identity with the victim's email on a provider that doesn't itself enforce MFA, that's a full bypass of the target app's MFA setting. **MFA enforced only at a reverse proxy** in front of a legacy backend — hitting the backend server directly (if reachable, per `web-recon`'s CDN/origin-discovery techniques) skips it entirely.

**MFA management surface**: does changing/removing MFA require
re-authentication? Is the management endpoint CSRF-protected? Is it
IDOR-able to modify another user's MFA settings?

**Recovery path is usually the weak point**: recovery/backup codes need the rigor of a password-reset token (long/random, single-use, brute-force-protected, user notified on use). Review an MFA *reset* process as deeply as password reset (WSTG-ATHN-08). Security-question fallback defeats MFA.

**OTP brute-force math (TOTP)**: 6-digit codes have 1,000,000 possibilities. At 10 requests/sec, accepting only the *current* code gives ~4%/hour, ~58%/24h; accepting 5 valid codes gives ~16%/hour, ~99%/24h. Check lockout after N failed OTP attempts, IP-level throttling across accounts, logging of failures, and injection safety in the OTP field (try SQL wildcards).

**HOTP/TOTP secret checks**: server-generated shared secret should be
≥128 bits required, ≥160 bits recommended (RFC 4226) from a CSPRNG; if the user can supply their own
secret, enforce a minimum length and sanitize it like any other input.

**Email/SMS/phone OTP**: same entropy/expiry/single-use questions as password-reset tokens; additionally check whether requesting a new code invalidates the old one (can be abused to lock a legitimate user out by repeatedly requesting), and whether there's rate limiting on SMS/voice specifically (cost/harassment vector distinct from brute-force risk).

**Push-notification MFA**: does the push carry context (IP, location, device) for an informed decision, or is it a bare "approve?" prompt open to MFA fatigue? Is there number matching? Is repeated push spamming rate limited?

**IP/location-based factor**: usually implemented as "skip MFA from
trusted ranges" — check for `X-Forwarded-For` spoofability if the app
trusts it blindly (and check injection safety of that header too), and
review whether "trusted" ranges include guest wifi, dynamic IPs, or public
cloud ranges an attacker could just rent (AWS/Azure) and originate from.

**Client certificates / mTLS** as a factor or the whole login: `bypass.md`, "Client certificates (mTLS)".

### MFA binding, tamper and enrollment tests

These ask whether the second factor is *bound* to the right user, session and moment. Prerequisites: two tester-owned accounts A and B, both with MFA enrolled and you holding each one's authenticator (TOTP secret, test mailbox/SMS number), plus one account C with no MFA yet. Create and record them per `rules/core.md` §2. Passkeys as the factor: `skill_ref('web-auth', 'passkeys-webauthn')`.

Run in this order; each row has a control (A completes MFA normally) so a failure is attributable.

| # | Test | Secure result | Finding if |
|---|---|---|---|
| 1 | **Half-authenticated session**: finish step 1 (password) as A, then call an authenticated API/page directly with that session, no OTP | 401/403 or redirect to the OTP step | data or actions available before the OTP (change email, read profile, create API key) |
| 2 | **OTP not bound to user**: log in as A through step 1, submit **B's** currently valid OTP at step 2 | rejected | A's session is completed with B's code |
| 3 | **Identifier swap in step 2**: log in as A, then change `username`/`user_id`/`email`/`mfa_token` in the step-2 request to B while sending B's valid OTP (and the reverse: B's pending state, A's identifier) | rejected | session issued for the swapped identity, i.e. the OTP check trusts a client-supplied user |
| 4 | **Pending-step artifact**: replay the step-1 `mfa_token`/`challenge_id`/pre-auth cookie after use, after 10+ minutes, from a different client/IP, and with a second login for the same user started in between | single-use, short-lived, bound to the login attempt | reusable, never expires, or valid across logins |
| 5 | **Response/status manipulation**: intercept the failing OTP response and flip `{"success":false}`/`401` to success, then load the next page | server still gates the following request | only client-side logic changes. Prove by sending the *next* request with the original (unflipped) session: if it succeeds the server never enforced the step. A flipped response that merely makes the UI advance and then fails server-side is a **false positive** |
| 6 | **Code reuse**: submit the same valid TOTP/email OTP twice (two sessions of A, within its window), and an email/SMS code after a newer code was requested | second use rejected (RFC 6238 §5.2: a verifier MUST NOT accept a second attempt of the same OTP) | replayable inside the window or after being superseded |
| 7 | **Window width**: generate adjacent codes for your own secret (`oathtool --totp -b <SECRET> --now "<UTC time ± 30s·k>"`) and submit one per request for k = ±1, ±2, ±5 | RFC 6238 recommends accepting at most one step of drift | many steps accepted (this multiplies brute-force odds, see the math above) |
| 8 | **Factor downgrade**: change `method`/`factor`/`type` (`totp` → `sms` → `email`/`backup`) or the endpoint version (`/v1/mfa` vs `/v2/mfa`) at step 2 | only enrolled, policy-allowed factors | weaker or un-enrolled factor accepted, or the OTP field accepts a blank/`null`/`0000` value |
| 9 | **Remember-this-device cookie**: copy A's trusted-device cookie/token into a fresh session for B; edit its payload | bound to user and device, signed | works for B, or is a forgeable/unsigned value (`web-session` for cookie/JWT forging) |
| 10 | **Counter scope**: run a bounded number of wrong OTPs (see below), start a *new* login for the same account, and continue; repeat from a second source address | attempts counted per account | counter resets per session/IP, so the lockout can be restarted at will |

**Row 3 from the code page on.** Where a cookie or parameter at the code step names the account (`verify=`, `user=`),
set it to B already on the request for the code page, which may send or generate B's code, then submit that code. A
session for B without B's password is the finding; with an uncapped code (row 10) it opens any account whose name is
known. Guess no code past the bounded check below.

**Bounded brute-force check.** Do not enumerate the code space. Measure the control: ≤ 15 wrong OTPs on test account A at one request/second; record at which attempt (if any) the response changes (429, lockout, forced re-login, delay) and whether the *correct* code is then still accepted. A burst the harness flags opens the `noise` gate; ask, do not reshape the burst. "No throttle observed in 15 attempts at 1 req/s" plus the window width from row 7 is enough to report the OTP space as unprotected; compute the expected time from the math above.

**Enrollment and disable flows** (the usual real-world bypass):

1. *Enroll-takeover*: with account C (no MFA) and only a password session, start enrollment, note whether you can complete it without re-entering the password. An attacker with a stolen password who enrolls first owns the factor. Also check whether a **second** enrollment on an account that already has MFA is allowed without presenting the existing factor.
2. *Disable/change*: does turning MFA off, changing the phone number, or re-seeding the TOTP secret demand the current factor plus the password? Replay the request with a session that completed only step 1, with a different `user_id` (IDOR on A→B, both yours), and from a cross-site form (CSRF, `web-session`'s methodology).
3. *Recovery codes*: can they be displayed again without re-auth, does regenerating invalidate the old set, are they accepted as a *password-less* factor, is their format guessable (short numeric)?
4. *Enrollment secret exposure*: is the TOTP seed/QR available again after enrollment, or in an API response to the half-authenticated session? Seeds seen in logs or analytics requests are a finding.
5. After each test restore the account state through the product (re-enroll, disable) and remove the fixtures you registered.

**Completion.** Every row of the table has a recorded result for each factor type the app offers; enrollment/disable has a result for C and A; each *accepted* row carries evidence that a session for the wrong identity or without the factor read data (grade *effect* per `skill_ref('web-methodology','effect-proofs')`); flipped-response rows carry the unflipped-session control.
