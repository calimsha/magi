# Password Reset, Recovery & Remember-Me

## Vulnerable Remember-Me / Password Manager Interaction (WSTG-ATHN-04)

Objective: confirm "remember me" and autofill don't leak credentials or create abuse surface.

Check where credentials/tokens live: **client-side storage must never hold raw credentials**; inspect localStorage/sessionStorage/cookies for encoded (not encrypted) passwords, which are plaintext. Verify what's stored is a server-issued *token* with a sane lifetime (`web-session`'s timeout testing); a never-expiring remember-me token is a standing takeover risk.

**A cookie built from the credential** (`base64(username:md5(password))`, or any hash of known fields): decode your own
and recompute it from your password to confirm the recipe (no match: a salt or a server key may be in it, and no guess
can be built without it). Then:
- each password guess is a cookie, tried on a protected page, where the login form's lockout and CAPTCHA may not apply
  (password guessing: the bounds and `noise` gate of `references/credentials-lockout.md`, your test account);
- another user's cookie (XSS, a log) holds a hash to crack offline (`crack` gate, `skill_ref('web-crypto',
  'primitives')`); logging in with what it yields is `cred-use`.

**Auto-injected credential abuse surface**: a form that silently autofills/submits credentials becomes a target for clickjacking (trick the user into submitting the hidden form) and CSRF (trigger a state change using the auto-authenticated session) — chain into `web-client-side` (clickjacking) and `web-session` (CSRF).

## Weak Security Question/Answer (WSTG-ATHN-07)

Pre-generated question weaknesses: answer known to family/friends (mother's maiden name, DOB), easily guessed (favorite color), brute-forceable against a public list (teacher's first name), or publicly discoverable (favorite movie on a social profile).

Self-generated question weaknesses: trivial Q&A (`"What is 1+1?"`, or restating the password).

Test procedure: enumerate every offered question by repeatedly creating accounts / walking the recovery flow. With `web-identity`'s account enumeration, self-generated questions become harvestable per account. Check whether guessing answers is rate-limited (lockout testing: `references/credentials-lockout.md`); a lockout here can DoS legitimate users' recovery.

## Weak Password Reset/Change (WSTG-ATHN-08)

Objective: this flow is an *alternate path to full account access*; it must be at least as strong as login.

General checks across every implementation: is the reset flow weaker than
normal login (especially: does it skip MFA)? Is there rate limiting on
initiation and token entry? Does it leak account existence (chain into
`web-identity`'s enumeration techniques)?

**Email — new password sent directly**: weakest pattern. Check: is the user forced to change it on first login (it sat in plaintext in an inbox)? Is the new password CSPRNG-generated with real entropy (passphrase-style, not just random chars)? Is the app instead sending back the *existing* password — implies plaintext or reversible storage, a critical finding on its own. Is the sending domain SPF/DKIM/DMARC protected against spoofing?

**Email — reset link with token**: check: HTTPS only (plaintext-transported token is interceptable); single-use (does the link still work after already being used once — persistent backdoor if so); time-limited (should rarely exceed ~1 hour); token entropy — CSPRNG, **≥128 bits** (32 hex chars); never a deterministic derivation like `md5($email)` or a weak-PRNG GUID; server-side storage of the token should be hashed, not plaintext (DB compromise otherwise directly yields usable reset tokens). If a **JWT** is used instead of an opaque token, apply the usual JWT checks (signature verified, `alg: none` acceptance, brute-forceable HMAC secret — see `web-session`'s JWT testing). A time-ordered token (v1 UUID, ObjectId, timestamp plus counter): bracket it between two of yours, `skill_ref('web-session', 'lifecycle')`.
```
# IDOR on the reset link itself
reset.php?userid=1&token=123456   → try userid=2 with the same token
```
**Token checked at all?** Finish a reset of your own test account with the token removed from URL and body, then empty.
Accepted: repeat it with the hidden `username`/`user_id` of your second test account. That password changed without a
token is takeover of any account the request can name.

**Host header trust** — if the reset email's link is built from the
request's `Host` header, an attacker who can inject a malicious Host value
can steal the token by redirecting the email link to an attacker-controlled
domain (chain into `web-injection-http`'s Host Header Injection test).
**Referrer leakage** — if the reset page loads any third-party
scripts/trackers, the token embedded in the URL leaks via the `Referer`
header unless `Referrer-Policy` is set.

**SMS/phone-call tokens**: typically only 6 numeric digits (~20 bits), weaker than an email token: test the brute-force protection. Same single-use/expiry checks apply, plus: rate limiting to prevent SMS-bombing (cost to the operator, harassment vector), and note that anyone with physical device access can usually answer an unlocked/backgrounded call without a PIN.

**Security-question-based reset**: inherently weak — see WSTG-ATHN-07
above; flag it as the weakest link if it's an option at all.

**Identity/config-change without re-auth is a reset-flow bypass**: if a logged-in session can change the recovery email/phone *without* re-authenticating, a stolen session cookie redirects password reset to the attacker. Any security-relevant field (email, MFA config, backup settings) must force re-auth.

**Authenticated password-change checks**: is user ID trusted from a
client-supplied parameter (IDOR to change someone else's password)? Is
re-authentication required before the change takes effect (protects an
unattended, already-logged-in session)? Is the form CSRF-protected if
re-auth isn't required? Is the policy the same strength as
registration/reset?

**Current-password oracle**: send a wrong, then the right current password, each with two *different* new passwords.
Distinct answers ("current password incorrect", "new passwords do not match") test a guess without changing anything.
Then see whether these attempts count in the login's lockout, and whether a hidden `username` set to your second
account is honored. Guessing keeps the bounds and `noise` gate of `references/credentials-lockout.md`.

### Passwordless magic-link and emailed-code login (WSTG-ATHN-06 / ATHN-08 family)

A login link or code emailed to the user is a password-reset token that logs in directly, so apply every reset-token check above plus the following, using two tester mailboxes (A, B; a local catcher such as Mailpit is enough):

1. **Binding**: request a link as A, open it in a *different browser/profile* than the one that requested it. Secure designs bind the link to the requesting browser (cookie/nonce) or require a code entry there; an unbound link means anyone who receives or intercepts it (forwarded mail, mail-scanner prefetch, shared mailbox) gets the session.
2. **Single use and supersession**: reuse a used link; use link 1 after link 2 was requested; use it after its stated expiry (record the observed lifetime).
3. **Identifier swap**: request for A, then change the `email`/`user_id`/`state` parameter in the verification request or in the link to B; the link must verify only the identity it was minted for.
4. **Mail-scanner/prefetch consumption**: a link consumed by a GET (security gateways and link previewers follow GETs) should require a POST confirmation or an in-page code; if a GET logs in, record that a scanner can both burn and replay it.
5. **Link construction**: host from the `Host`/`X-Forwarded-Host` header (`skill_ref('web-injection-http', 'host-header')`); token in the response to the *requesting* call; token entropy and structure (decode: is it `base64(email:timestamp)`, a JWT, a sequential ID?).
6. **Redirect after login**: `next=`/`redirect=` parameter on the magic link must not allow an external host (token and session leak via `Referer` or open redirect).
7. **Pre-account state**: for an address with no account, does a link create a verified account that a later registrant inherits (see `skill_ref('web-identity', 'provisioning')`, pre-account hijacking)?
8. **Rate limits**: resend and verification attempts per address and per source, bounded as in `references/credentials-lockout.md`.

Completion: each of the eight rows has a result with a control (the happy-path link in the requesting browser works once). Redeeming your own valid link in a second browser is normal bearer-link behaviour for many passwordless designs, not a finding by itself. A finding needs one of: a documented browser-binding or same-device requirement the application violates, the link/token leaking to a third party (Referer, open redirect, `Host`-built link, response body), or identity confusion (a session for B from A's link, a pre-account takeover), each followed by one authenticated read.
