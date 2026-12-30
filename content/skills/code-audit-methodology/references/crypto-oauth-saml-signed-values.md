
# Code Audit Crypto & Token Validation — OAuth/OIDC, SAML, Project-Invented Signed Values

Scope/ROE and severity caveats: see `code-audit-methodology`.

Sections 3-5 of the verifier-side review that starts in `references/crypto-token-validation.md`
(the producer/consumer inventory of section 1, JWT/JWS in section 2, calibration and local proof in section 8).
A proof signs with **throwaway keys you generate**, where the spine puts it (a local instance:
`references/dynamic-verification.md`).

## Scope

- OAuth 2.0 / OIDC, client side and authorization-server side
- SAML service-provider validation
- Signed or MAC'd values the project invented (cookies, reset links, API keys)

## 3. OAuth 2.0 and OIDC

Baseline: RFC 9700 (OAuth 2.0 Security BCP)

**Client (login with X, token consumer).** Read the callback handler end to end:

1. `state` generated per attempt, stored in the *user agent's* session, compared on the callback
   before the code is exchanged (section 4.7); a `state` that is a constant, absent, or compared with
   `==` against a value read from the same request is not a control;
2. PKCE: `code_verifier` kept server-side, `S256` not `plain`; for OIDC, `nonce` placed in the request
   and compared with the ID token's claim (sections 2.1.1, 4.5.3);
3. ID token validated as in `references/crypto-token-validation.md`, section 2, including `aud == client_id` and `iss` equal to the
   issuer the *client chose before redirecting* (mix-up, section 4.4);
4. `redirect_uri` built from configuration, not from the request `Host`/`X-Forwarded-Host`
   (`url_for(..., _external=True)`, `request.getRequestURL()`, `$request->getSchemeAndHttpHost()`): a
   Host-derived value leaks the code to an attacker host;
5. account linking: an existing local account attached to an IdP identity by unverified email.

**Authorization server (the project issues tokens).**

- `redirect_uri` matched by **exact string** (section 2.1; 4.1.3). Grep the comparison:
  `startsWith`, `startswith`, `contains`, `endsWith`, `indexOf`, an unanchored regex, wildcard
  subdomains, special-casing of `localhost`;
- authorization code single-use, bound to `client_id` **and** `redirect_uri`, short-lived, and replay
  revokes the tokens already issued;
- PKCE verifier compared when a `code_challenge` was sent, and the token endpoint rejects a verifier
  when none was (downgrade, section 4.8); public clients require PKCE;
- implicit grant and ROPC removed or confined (sections 2.1.2, 2.4); refresh tokens rotated or sender-constrained (section 2.2.2);
- confidential-client secret compared in constant time; scopes narrowed, never widened, at the token endpoint.

Exploitation: `web-authz` (`skill_ref('web-authz', 'oauth')`).

## 4. SAML service-provider code

The question: **is the data the application consumes exactly the data the signature covers?**

1. Library and version first. Known parser-differential and wrapping advisories: ruby-saml < 1.12.4 and
   1.13.0-1.17.x (CVE-2024-45409 GHSA-jw9c-mfg7-9rx2;
   CVE-2025-25291/25292, fixed 1.18.0, GHSA-4vc4-m8qh-g8jm,
   GHSA-754f-8gm6-c4r2); npm `xml-crypto` < 6.0.1 / < 3.2.1 / < 2.1.6
   (CVE-2025-29774/29775, GHSA-9p8x-f768-wp2g).
2. Locate the signed element and the consumed element. Verification by one XML parser and extraction
   by another (REXML vs Nokogiri), or `//Assertion`/`getElementsByTagName('Assertion')[0]` run **after**
   verifying a different node, is the wrapping shape. The consumer must read attributes from the node
   whose reference digest was verified, found by ID.
3. Signature **required**: `if signature present then verify` fails open. Both `WantAssertionsSigned`
   and the response signature policy are read from configuration; check the default of the library.
4. Conditions: `Audience`, `NotBefore`/`NotOnOrAfter`, `Recipient`, `Destination`, `InResponseTo`
   (matched to a request this SP issued), assertion-ID replay cache.
5. IdP trust: the certificate/fingerprint comes from configuration, not from the message's `KeyInfo`.
6. XML parsing hardened (DTD/entities off — `web-injection-xml`); NameID text with a comment inside
   must not truncate (read the extraction, not only the library).

Exploitation and sample wrapping shapes: `web-authz` (`skill_ref('web-authz', 'saml')`).

## 5. Signed and MAC'd values the project invented

Reset links, invite tokens, "remember me", API keys, signed cookies, download URLs. Per scheme, ask:

- **Purpose binding.** Does the MAC cover *what it authorizes and for whom*, plus an expiry? One key and
  one salt for every `dumps`/`sign` call lets a token minted for email confirmation act as a reset
  token (Django `signing.dumps(salt=...)` plus `loads(max_age=...)`; Rails `MessageVerifier` `purpose:`;
  Laravel signed URLs bind the full URL).
- **Ambiguous concatenation.** `hmac(secret, user + role)` equates `("ab","c")` and `("a","bc")`; a
  separator-less join or `hash(secret + message)` (length extension on MD5/SHA-1/SHA-2) is not an HMAC.
- **Comparison.** `==`/`equals`/`strcmp` on a MAC is timing-variable; the repair is `hmac.compare_digest`,
  `crypto.timingSafeEqual`, `MessageDigest.isEqual`, `hash_equals`, `subtle.ConstantTimeCompare`,
  `CryptographicOperations.FixedTimeEquals`. Real, usually low: rate it by what the MAC guards.
- **Truncation, optional verification,** and a verify routine that returns a value instead of raising
  (a falsy result consumed as "ok").
- **Server-state alternative.** A random 128-bit token stored server-side with an expiry and a
  single-use `UPDATE ... WHERE used IS NULL` beats a MAC scheme; the audit question is whether the
  project got the stateful version right (`references/concurrency-races.md`, one-time tokens).

## Next steps

- Calibration, caller-side evidence, impact, safe proof and completion for these sections → `references/crypto-token-validation.md`, section 8; the section-1 table there needs a verdict per row
- A secret or key found in the tree, and the live-routing question → `references/framework-secrets.md`
- Session cookie, rotation and CSRF around the token → `references/session-csrf-review.md`
- Exploiting a confirmed flaw → `web-session`, `web-authz` (`oauth`, `saml`), `web-crypto`
