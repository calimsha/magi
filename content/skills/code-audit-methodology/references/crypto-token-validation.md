
# Code Audit Crypto & Token Validation — Inventory, JWT/JWS, Calibration and Local Proof

Scope/ROE and severity caveats: see `code-audit-methodology`.

The **verifier-side** review: what the code that consumes a token, signature or ciphertext
concludes from it. A proof signs with **throwaway keys you generate**, where the spine puts it (a local
instance: `references/dynamic-verification.md`). A key found in the tree is a credential, not a test fixture:
`references/framework-secrets.md` and `references/secrets-history.md`. Sections 3-7 of this review are
`references/crypto-oauth-saml-signed-values.md` and `references/crypto-symmetric-tls.md`; the calibration and
completion section 8 below covers all of them.

## Scope

- The producer/consumer inventory that makes "all tokens reviewed" checkable
- JWT/JWS verification: decode vs verify, algorithm pinning, key selection, claims
- OAuth 2.0 / OIDC, SAML and project-invented signed values (sections 3-5) → `references/crypto-oauth-saml-signed-values.md`
- Symmetric crypto, RSA, hashing, randomness and TLS verification (sections 6-7) → `references/crypto-symmetric-tls.md`
- Calibration, caller-side evidence, impact, safe proof, completion

## 1. Inventory: every producer and every consumer

Build the table before reading any verifier, one row per artifact:

| Artifact | Producer (file:function) | Consumer(s) | Key source | What the consumer concludes |
|---|---|---|---|---|
| access JWT | `auth/issue.ts:signAccess` | `middleware/auth.ts:requireAuth`, WS handshake, gRPC interceptor | `env.JWT_SECRET` | principal id + role |

Sweep (extend per language; a hit with no row is a missing row):

```bash
rg -n --no-heading -i 'jwt|jws|jwk|jose|jsonwebtoken|PyJWT|jwt\.decode|parseClaims|ValidateToken|ReadJwtToken|saml|assertion|oidc|id_token|itsdangerous|signing\.(dumps|loads)|MessageVerifier|hmac|createHmac|Mac\.getInstance|SignedCookie|signed_id|temporarySignedRoute' \
  /workspace/<name> -g '!**/node_modules/**' -g '!**/vendor/**' -g '!**/test*/**' -g '!**/*.min.js'
```

Record the verifier per artifact so a re-spawn inherits it:
`record_map(components=[{"component": "<path>", "facts": ["token-verifier=<file:function>", "token-key=<where the key comes from>"]}])`.
Every consumer is an entry point's gate; a consumer on a WebSocket handshake, a gRPC interceptor or a
queue message is a separate row (`references/entrypoints-rpc-realtime.md`).

## 2. JWT / JWS: verify, pin, select the key, check the claims

Ordered: an earlier failure makes later steps moot. Baseline: RFC 8725 sections 3.1-3.12.

**Step 1 — is it verified at all?** Grep the *non-verifying* forms and trace each result to a decision:

| Stack | Reads without verifying | Verifies |
|---|---|---|
| Node | `jwt.decode(`, `jose.decodeJwt`, `jwt-decode` (client lib) | `jwt.verify(`, `jose.jwtVerify` |
| Python | `jwt.decode(..., options={"verify_signature": False})`, PyJWT 1.x `verify=False`, `get_unverified_claims` | `jwt.decode(tok, key, algorithms=[...])` |
| Java | auth0 `JWT.decode(`; jjwt before 0.12 `parse(`/`parseClaimsJwt(` accept **unsigned** tokens (read the pinned version) | `JWT.require(alg)...build().verify(`; jjwt `parseClaimsJws`/`parseSignedClaims` |
| Go | golang-jwt `ParseUnverified` | `jwt.Parse` with a `Keyfunc` that checks `token.Method` |
| .NET | `JwtSecurityTokenHandler.ReadJwtToken`, `new JwtSecurityToken(str)` | `ValidateToken(tok, TokenValidationParameters, out _)` |
| PHP | manual `base64_decode(explode('.', $t)[1])` | firebase/php-jwt `JWT::decode($t, new Key($k, 'RS256'))` |
| Ruby | `JWT.decode(t, nil, false)` | `JWT.decode(t, key, true, algorithm: 'RS256')` |

Reading a claim for display or routing before verification is fine; reading `sub`/`role`/`tenant`
to pick a database row or grant access is a finding. Also grep `TokenValidationParameters` for
`RequireSignedTokens = false`, `ValidateIssuerSigningKey = false`, and a `SignatureValidator`
delegate that returns `new JwtSecurityToken(token)` (accepts anything).

**Step 2 — is the algorithm pinned by the verifier?** The verifier must name the accepted algorithm(s);
the token's `alg` header must never choose. Read the `algorithms` argument and the key it is paired with:

- an algorithm list that mixes `HS*` with `RS*`/`ES*` while one key variable serves both: the
  HMAC-with-the-public-key confusion (the RSA public key is accepted as the HMAC secret);
- `alg: none` accepted when the list is absent and the key is empty or falsy (RFC 8725 section 3.2);
- a key *type* not checked against the algorithm (library versions that took a PEM public key as an HMAC secret).

Version-gated, so read the lockfile first: `jsonwebtoken` < 9.0.0 (CVE-2022-23540 insecure default
algorithm, CVE-2022-23529; GHSA-qwph-4952-7xr6),
PyJWT 1.5.0-2.3.x (CVE-2022-29217 key confusion through non-blocklisted public key formats;
GHSA-ffqj-6fqr-9h24). Whether the *pinned* version
is exposed is the handler's `cve` helper's call (`skill="cve-research"`); the audit's contribution
is the call site, the version and whether the `algorithms` argument is present.

**Step 3 — where does the key come from?** The key must be chosen by the server, not by the token.

- `kid` used as a file name, a database key or a URL component without validation (path traversal,
  SQL injection, SSRF at the key lookup);
- `jku`, `x5u`, `jwk`, `x5c` honoured from the token header: the token carries its own trust anchor;
- the JWKS URL derived from the token's `iss` claim, or one `JWKSource` shared across issuers: the
  issuer string decides which keys are trusted. The JWKS URL belongs in configuration, keyed per issuer;
- JWKS cached forever (no rotation) or refetched on every unknown `kid` (an unauthenticated amplification
  loop — `references/resource-exhaustion.md`);
- the HS secret: a literal, a short word, a `.env.example` default, the same value in every environment.
  Where the key is in the tree: `references/framework-secrets.md`.

**Step 4 — are the claims checked, against configuration?**

- `iss` compared exactly to the configured issuer; `aud` must contain **this** service's identifier
  (RFC 8725 sections 3.8, 3.9). One IdP issuing tokens for services A and B, with B ignoring `aud`, lets
  a token minted for A act on B (cross-JWT confusion, section 2.8; add `typ`/`token_use`, section 3.11,
  so an ID token cannot be replayed as an access token);
- `exp`/`nbf` enforced with a bounded leeway; `ValidateLifetime = false` or `ignoreExpiration: true` is a finding wherever the token is a credential;
- the principal key: `sub` is unique only **per issuer**, so identity is `(iss, sub)`. A lookup by
  `email` or `preferred_username` is an account-takeover shape unless `email_verified` is enforced and
  the claim is not user-editable at the IdP;
- authorization taken from claims the end user can influence at the IdP (`roles`, `groups`, `scope`)
  rather than from server-side state — name who can edit the claim.

**Step 5 — lifecycle.** Refresh-token rotation, reuse detection, revocation on logout and password
change; a JWT stored as the cookie session cannot be revoked before `exp` (→ `references/session-csrf-review.md`).

Exploitation of a confirmed flaw: `web-session` (`skill_ref('web-session', 'tokens-hsts')`, JWT section).

## 8. Calibration, evidence and local proof

**Known-positive calibration.** Seed a scratch file (never the audited tree) with one instance of each
shape in the section being run — a `jwt.decode` feeding an authorization decision, an `algorithms` list
mixing `HS256` and `RS256`, an `aud`-less verify, a prefix `redirect_uri` compare, a `verify=False` — and
run the same rule or `rg` sweep over it with the harness of `references/model-packaging-calibration.md`. A
sweep that does not fire on the seeded file proves nothing about the tree.

**Caller-side evidence.** For every candidate, quote the consumer: the line that turns the token into a
principal and the first authorization decision it feeds, plus which entry points reach that consumer
(HTTP, WebSocket handshake, gRPC interceptor). A verifier no entry point reaches is not exploitable.

**Safe local proof for a JWT verifier** (when a local instance is used: throwaway key, seeded users; `openssl`
and `base64` are in the base image):

```bash
b64u() { base64 -w0 | tr '+/' '-_' | tr -d '='; }
P=$(printf '{"sub":"seeded-user-2","iss":"http://localhost:9000","aud":"local-api","exp":4102444800}' | b64u)

# unsigned token (alg none) — positive for "verifier skips the signature"
H=$(printf '{"alg":"none","typ":"JWT"}' | b64u); printf '%s.%s.' "$H" "$P" > /tmp/t_none

# HMAC keyed with the RSA public key file — positive for algorithm confusion
H=$(printf '{"alg":"HS256","typ":"JWT"}' | b64u)
S=$(printf '%s.%s' "$H" "$P" | openssl dgst -sha256 -mac HMAC -macopt hexkey:"$(od -An -tx1 pub.pem | tr -d ' \n')" -binary | b64u)
printf '%s.%s.%s' "$H" "$P" "$S" > /tmp/t_hs
```

Send each to the same protected endpoint with `curl -H "Authorization: Bearer $(cat /tmp/t_none)"`.
Controls: the correctly signed token for the same user must be accepted (the probe works), a token with
a wrong `aud`, an expired one and one signed with an unrelated key must be rejected (the verifier
checks something). Acceptance of an attack token with those controls in place is the proof.

**Impact statement** names the principal an attacker becomes (any user, a chosen user, an admin),
what the consumer then allows, and the precondition (a public key, a leaked secret, nothing).

**Completion.** Every row of the section-1 table has a verdict: *correct* (the controls ran), *flawed*
(proof attached), or *unreachable* (callers named). A zero from a sweep counts only with its
calibration on file.

## Next steps

- A secret or key found in the tree, and the live-routing question → `references/framework-secrets.md`, `references/source-to-live-routing.md`
- Session cookie, rotation and CSRF around the token → `references/session-csrf-review.md`
- Language sink lists → the `code-audit-languages` reference of the stack; per-framework settings → `references/framework-checks.md`
- Exploiting a confirmed flaw → `web-session`, `web-authz` (`oauth`, `saml`), `web-crypto`
