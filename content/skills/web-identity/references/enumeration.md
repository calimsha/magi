# Account Enumeration & Guessable Accounts (WSTG-IDNT-04)

Objective: determine whether the authentication surface (or an adjacent flow: registration, password recovery) leaks whether a username exists, feeding targeted brute-force/credential-stuffing.

Throughout this reference, every list of real or guessed login names tried against an authentication endpoint (a login, reset or registration form or API, whatever its interface) asks the `noise` gate first (step 5 of the rate strategy below says what it carries).

**Baseline three states and diff them** — record full response (status code, body length, timing) for each:
1. Valid username + valid password (success baseline)
2. Valid username + wrong password
3. Invalid username + wrong password

The app should return identical status/length/wording for (2) and (3). Any difference (wording, length, status code, redirect target) is an enumeration oracle.

**Other channels beyond the login error message**:
- **URL/redirect params** with distinguishable error codes: `err.jsp?User=baduser&Error=0` vs `...&Error=2`.
- **URI probing**: per-user paths that 403 (exists) vs 404: `/account1` → 403, `/account2` → 404.
- **Page title** differs between "Invalid user" and "Invalid authentication".
- **Password-recovery messages**: `"email address is not valid or user was not found"` vs `"password has been sent"`; test this flow separately from login.
- **"Friendly" 404s**: a nonexistent user returns `200 OK` with a placeholder distinguishable from the real profile.
- **Response timing**: a request triggering a real downstream action (sending a recovery email) takes longer than one short-circuiting on an invalid username; works even when other signals are equalized. A password may be hashed only for a name that exists: compare your test account and a made-up name several times each (below the lockout threshold), first with a short wrong password, then with a very long one (100+ characters), which widens the gap for some hash functions only.
- **Lockout**: test whether only a name that exists locks after N wrong passwords and says so; made-up names that lock too are no oracle. It locks its owner out: prove it with your test account against a made-up name, and send it at no other name without a `noise` decision that states the lock.

**Guessing valid usernames directly** when a predictable structure exists (`firstinitial+lastname`, sequential IDs like `CN000100`/`CN000101`, realm-prefixed like `R1001`): derive candidates from the observed pattern, from org staff names/LDAP/Google dorking, or from a public naming convention (`fmercury` → guess `rtaylor` for another known name), then script requests to test each.

### Rate & threshold strategy (the lockout/ban discipline)

Operational risk is two-sided: **victim-side** (each probe of a *valid* username with a wrong password increments that account's failure counter and can lock the user out) and **tester-side** (a WAF/IPS rule bans the pod's IP). Both are `noise`-class per `rules/core.md` §2.

Ordered method:
1. **Prefer zero-auth-failure channels first.** Registration ("email already registered"), password-reset, and URI probing (`/account/<name>` 403-vs-404) confirm existence *without touching the login failure counter*. Exhaust these before the login endpoint.
2. **Measure the threshold before scaling** — with one disposable account you own, find the lockout policy (`web-auth`'s lockout methodology): attempts before lockout, reset window, duration. Cap login probes per real username below it (one probe per username when the threshold is 5; aggregate risk compounds across the list).
3. **One attempt per user** — enumeration needs only the valid/invalid *difference*; a second probe adds little signal and doubles lockout contribution.
4. **Throttle and randomize order** to stay under any WAF threshold; if the target rate-limits (429s, CAPTCHA), stop: that is a block (`rules/core.md` §1).
5. **Gate before the sweep** — raise `gate_request(kind="noise", ...)` with the list size, per-user attempt cap, and rate, and continue with other work meanwhile.
6. **Record the oracle, not the list**: the finding is the enumeration *channel* with a few proven examples; a harvested list of 10,000 usernames is bulk PII. Keep counts and a sample; any full list stays in `/workspace/evidence/` per `rules/core.md` §8, never in findings.

**Reserved-username takeover** — verify `admin`/`administrator`/`moderator` (and case variants) are blocked at registration *and* at profile-username edit; many apps guard only registration.

**Identifier normalization and collisions** — the uniqueness check at registration, the lookup at login and the lookup at reset can each normalize differently, which yields duplicate accounts, enumeration oracles and takeover. With two tester accounts, register `alice-<r>@example.test` then try: case (`Alice-<r>@…`), leading/trailing space, Unicode compatibility forms (fullwidth `ａlice`, ligatures; NFKC folds them), confusable letters (Cyrillic `а` for Latin `a`), plus-addressing (`alice+x@`), dot variants where the mail provider ignores dots, and a Turkish dotless `ı`. Outcomes: the second registration succeeds yet logs into or resets the first account (takeover); login treats the variants as one account while registration treats them as two (duplicate accounts, enumeration by "already registered" differing from login); the display name or `@mention` handle renders as the reserved name (`admin` lookalike). Use only addresses on a domain and mailbox you control; discard the accounts afterwards.

Remediation to cite: identical generic error message across all failure modes; delete default/test accounts before production release; one canonical identifier form (normalize, then compare) used by registration, login and reset.
