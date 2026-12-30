# OAuth 2.0 Weaknesses (WSTG-ATHZ-05)

This file is OAuth 2.0 (delegated access). When the application accepts an `id_token`, UserInfo claims or a social-login assertion to log a user in or link accounts, that is OpenID Connect relying-party testing: `skill_ref('web-authz', 'oidc')`.

Grants and extensions other than the authorization-code flow (device code RFC 8628, client credentials, ROPC and implicit left enabled, token exchange/JWT bearer, PAR/JAR/DPoP, refresh rotation, dynamic client registration, native apps): `skill_ref('web-authz', 'oauth-flows-grants')` (grants), `oauth-flows-token-extensions` (exchange/JWT bearer/PAR/JAR/DPoP) and `oauth-flows-clients-refresh` (refresh, DCR, native apps).

Roles: **Resource Owner** (usually the user), **Client** (public: can't protect a secret, e.g. SPA/mobile; or confidential: backend service), **Authorization Server (AS)**, **Resource Server**.

### Identifying the Grant Type in Use

```http
POST /oauth/token
{"client_id":"...", "grant_type":"authorization_code", "code":"...", "code_verifier":"..."}
```
`grant_type` values: `password` (ROPC, deprecated), `client_credentials` (machine-to-machine), `authorization_code` (standard). Implicit has no `grant_type` (token returns from `/authorize`): spot it via `response_type=token` instead of `response_type=code`; `code_challenge=...` indicates PKCE.

**Deprecated/improper for public clients**: Authorization Code *without* PKCE, Client Credentials, Implicit, ROPC. **For confidential clients**: Client Credentials (except genuine machine-to-machine), Implicit, ROPC. Baseline: Authorization Code + PKCE.

### Credential Leakage via URL

Authorization `code`, `code_challenge`/`code_verifier`, and the raw access/refresh token under Implicit can end up in the URL, leaking via browser history, server logs, and the `Referer` header when a third-party resource loads on the callback page.
```
# Step through the OAuth flow in an intercepting proxy and grep for:
Referer: https://idp.example.com/...      # token/code leaking to a 3rd party
```
Implicit-flow token leakage is worse than code leakage: a leaked `code` needs the client secret/PKCE verifier to redeem, a leaked token is immediately usable.

### Authorization Server Weaknesses

**Insufficient `redirect_uri` validation:**
```
https://as.example.com/authorize?client_id=example-client&redirect_uri=http%3A%2F%2Fclient.evil.com%2F&...
```
If the AS redirects to an attacker-controlled `redirect_uri`, the `code` (or token, under implicit) lands in attacker hands. Pause the flow in a proxy and swap `redirect_uri` to a domain you control; also use the SSRF filter-bypass techniques (subdomain confusion, `@` tricks) against redirect validation.

Where only another host is refused, stay on the client's: `<registered-callback>/../<other-path>`, which the browser
resolves before it asks the client. It leaves `%2e%2e%2f` as it is, so that form (its `%` sent as `%25` in
`redirect_uri`) works only where the client's server decodes it. Then pick a page there that gives its URL away:
- for a token in the fragment, an open redirect to your server (the fragment follows a `3xx` whose `Location` has none);
- a script that posts `location.href` to its parent with `*`: frame the authorization URL from your page. It needs a
  client page that may be framed (`X-Frame-Options` on the provider's `3xx` does not stop it) and a provider session
  cookie set `SameSite=None`, in a browser that sends it there: Chrome does by default, Firefox and Safari do not;
- HTML you can inject there, for a `code` in the query: an image from your server with `referrerpolicy=unsafe-url`.
  Chrome then sends the whole URL without its fragment; in another browser, read the `Referer` you receive first.

With your own second account as victim, the proof is the token or `code` on your server and one read of that
account's data with it. Send a stolen `code` to the client's real callback in your own browser: where the provider
refuses it because the `redirect_uri` differs from the authorization request's, it is a leak, not a takeover.

**Authorization code injection**:
```
1. Send a valid code issued for client A against client B's token endpoint.
2. Send a code issued for resource owner Alice while authenticated as Mallory.
3. Send a code with a different redirect_uri than it was issued for.
4. Replay a code more than once.
```
For confidential clients (can't submit directly to `/token` yourself since that needs the client secret): capture Alice's code from the AS without completing her flow, then *start a fresh flow as Mallory* and substitute Alice's captured `code`+`state` into Mallory's callback — if the client ends up holding a token for Alice's resources, injection succeeded.

**PKCE downgrade**:
```
1. Authorization request missing code_challenge/code_challenge_method entirely.
2. Authorization request with an empty code_challenge value.
3. Authorization request with a forged code_challenge.
4. Token request missing code_verifier.
5. Token request with an empty code_verifier.
6. Token request with a valid code_verifier — but for a *different* authorization code.
```
Any of these succeeding means PKCE isn't actually being enforced — public clients are re-exposed to authorization-code interception.

**Consent-page CSRF** — inspect the authorization server's actual consent POST and
its CSRF defenses (form token, session binding and origin checks). In two controlled
browser sessions, test omission, mismatch and cross-session reuse of that mechanism,
then confirm whether a cross-site request can grant consent without the test user's
intent. OAuth `state` may be carried through this form, but accepting a missing or
mismatched value here alone does not prove consent CSRF. Follow `web-session`'s CSRF
methodology and the state-change gate before granting access.

**Consent-page clickjacking** — if the consent screen can be framed and the attacker knows the (public) `client_id`, they can trick the victim into unknowingly approving access via an invisible iframe:
```html
<iframe src="https://as.example.com/.../login-actions/required-action?execution=OAUTH_GRANT&client_id=example-client" width="500" height="500"></iframe>
```
Chain into `web-client-side`'s clickjacking test for the full framing methodology.

**Token lifetime validation**: access tokens should be short-lived (5-15 min typical); replay a captured token after the expected expiry and confirm the AS rejects it (403) rather than trusting a JWT's embedded claims. Refresh tokens should be **single-use, rotated on every exchange**: replay the *same* refresh token twice and confirm the second fails; then test whether using an already-invalidated refresh token triggers **theft detection** (the AS revokes the whole token family); absence is a gap worth flagging even if basic rotation works.

### OAuth Client Weaknesses

**Client callback CSRF binding** — RFC 6749 §10.12
requires the client to bind its redirection endpoint to the initiating user-agent
session; `state` is the usual carrier. Capture a valid authorization flow and test the
client callback with missing, mismatched and other-session `state`, using a fresh code
for each test. Compare with a matching-state control and verify whether an unintended
login or account link actually succeeds; code replay rejection is not proof of state
validation. Check any documented alternative CSRF binding before reporting missing
`state` as exploitable. This is separate from the authorization server's consent form.
A sibling subdomain that can plant a cookie may also steer an account-link callback:
`skill_ref('web-session', 'cookies-fixation')`, cookie tossing.

### A flow the client did not design

**Assumption:** only the flow the client's button starts is run, so a `code` ends up only in the client's callback.

**Signal:** social or enterprise login; a callback whose error branch redirects to the `Referer` or a caller-supplied URL; a provider that accepts several response types (Google has taken `id_token,code`; check that it still does).

**Where:** `response_type`, `response_mode`, `prompt=none`, what the callback does with a missing or unexpected parameter.

**Test** (your own accounts): from a page you host, `window.open` the authorization URL with the client's real `client_id` and `redirect_uri`, `response_type=id_token,code` (also the standard `code id_token`, with a `nonce` if the provider asks for one) and `prompt=none`. The answer moves into the fragment, so the callback finds no `code` in the query and takes its error path. Through HTTP redirects alone the `Referer` stays your page, usually cut to its origin, so listen at your site's root: a redirect back to it lands there, fragment included.

**Proof:** your page reads a `code` or token for the second test account, and redeeming it logs you in as that account. An `id_token` alone is a leak, not takeover, where the client only accepts `code`.

**Not it:** the provider rejects the combination or stops at an account chooser or consent, which replaces the `Referer`; the fragment dropped by a script redirect.

**Siblings:** with any script on the client's origin (self-XSS plus login CSRF included), start a silent flow (`prompt=none` with `response_type=token`, or `code` with no PKCE or your own pair) and read the result from a same-origin window.

**Identity the browser hands back**: after an implicit or in-page flow, the client's own login request carries the
provider's answer (`email`, `sub`, username) next to the token. Send it with your valid token and your second
account's identifier: a session as that account means the client never checked that the token belongs to it.

**Exposed client secret** (look on clients that shouldn't have one, i.e. public/SPA):
```bash
# Browser devtools → Debugger tab → Ctrl+Shift+F → search "client-secret", "client_secret"
# Or: step through the flow in a proxy and check the token-exchange body/params directly
```
A public client holding a `client_secret` at all is the finding.

**Improper token storage**: confidential clients keep tokens server-side. Public clients (SPAs) have no fully-safe storage, but `localStorage` is worst (persistent, exfiltrated by any XSS); prefer memory or short-lived session storage. Check directly:
```
Browser devtools → Application tab → Local Storage / Session Storage / Cookies
→ look for raw access/refresh tokens sitting in Local Storage specifically
```

**Severity.** Rate the demonstrated consequence on the flow that accepted the mutation
(`skill_ref('web-methodology', 'severity')`):

- **Critical:** a `redirect_uri` bypass that lets you intercept a code or token; silent linking or `nOAuth`
  granting takeover of another account; a PKCE downgrade that lets a public client's code be intercepted.
- **High:** absent `state` that enables login CSRF; a refresh token that can be replayed because rotation or reuse detection is missing; an ID token
  replayed against an API that trusts it.
- **Medium:** `code_challenge_method=plain` accepted with no usable interception path proven; a long-lived device
  code; no `iss` on the authorization response (a mix-up concern alone; no attacker-controlled OP shown).
- **Low:** front-channel logout that is accepted without validation; weak `acr`/`amr` checks where no MFA bypass was shown.

**Access token injection** — only applicable to flows where the token
comes back directly to the client (Implicit, ROPC, machine-to-machine):
```
1. Intercept an Implicit-flow authorization response containing a token.
2. Replace the legitimate token in that response with a different
   (previously leaked/stolen) token before it reaches the client.
3. If the client accepts and uses the substituted token as if it were
   its own session's token, injection succeeded — the client isn't
   binding the token to the specific authorization request that
   generated it (e.g. no `state`/`nonce` cross-check).
```
