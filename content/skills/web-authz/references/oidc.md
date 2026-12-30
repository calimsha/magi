# OpenID Connect Relying Party: ID-token validation and account linking (WSTG-ATHN-13)

This file tests the **relying party (RP)**, the application that consumes the ID token, not the identity provider (OP). Grant-type, redirect_uri, PKCE and consent tests stay in `references/oauth.md`; JWT signature/header attacks (`alg`, `kid`, `jku`) in `skill_ref('web-session', 'tokens-hsts')`.

JWT-bearer client assertions, PAR/JAR request objects and DPoP are tested in `skill_ref('web-authz', 'oauth-flows-token-extensions')`; CIBA in `skill_ref('web-authz', 'oauth-flows-clients-refresh')` (Step 12).

## Prerequisites

- Tester-owned identities only: two accounts at the OP (or a lab OP you control, e.g. a local Keycloak/Dex) and two local accounts at the RP. Never forge or replay tokens for real users, and never test OP signing keys of a production provider.
- The login flow captured in a proxy: authorization request (`scope=openid`, `response_type`, `nonce`, `state`, `response_mode`), the callback, the token response (`id_token`, `access_token`), and the discovery document `/.well-known/openid-configuration` (`issuer`, `jwks_uri`, endpoints).
- Creating accounts and linking identities is `state-change`; register fixtures first (`rules/core.md` §2).

## Step 1: classify the flow

Three different RP behaviours with different bugs: *login* with an external OP, *linking* an external identity to an already authenticated local account, and *recovery/registration* that trusts an OP email claim. Note which of `id_token`, UserInfo, or the access token the RP actually uses for identity (many RPs read email from UserInfo or from an unverified decode of the ID token).

## Step 2: ID-token validation matrix

Obtain a legitimate ID token for your tester account (replay against a local RP build or a lab OP when you must change claims, since you cannot re-sign a production OP's token). Mutate **one** condition per attempt; each must be rejected, and each has the unmodified token as control (accepted once).

| Mutation | Secure result | Notes |
|---|---|---|
| `iss` of another issuer or a near-match (`https://op.example/`, scheme/case/path change) | reject | RP compares to the configured issuer, not to what the token or discovery says |
| `aud` without this client's `client_id`; multiple audiences with unexpected `azp` | reject | a token minted for another client of the same OP, from your second app registration, must fail: cross-client token substitution |
| `exp` in the past | reject | |
| missing/wrong `nonce` (replayed from another login) | reject | the RP must bind `nonce` to the browser session that began the flow (Core §3.1.3.7) |
| Token from tester B presented in tester A's callback/session | A's session must not become B's | `state` and `nonce` bind the response to the starter |
| `alg: none`, HS256 signed with a public key | reject | see `web-session` tokens; with the code flow the TLS-fetched token response may be trusted without signature check per Core 3.1.3.7 step 6, so signature handling differs by RP: record which it does |
| Unsigned decode only (`jwt.decode`) | reject | static review of the RP if source is available |

Then: send the **access token** to UserInfo and present claims for subject B while the ID token's `sub` is A. The RP must require UserInfo `sub` to equal the ID token `sub`. `iat`/`nbf` are not required checks for ID tokens; test `exp` and `nonce` first and do not report a missing `nbf` check as a defect unless the deployment documents it.

## Step 3: identity key and email trust (the main account-takeover chain)

Local accounts must be keyed on `(iss, sub)`; email is a hint that needs `email_verified=true` *and* a provider the RP trusts to verify it.

1. **Unverified email**: with a lab OP, or a tester OP account where you can set an unverified address, log in with `email_verified=false` (or the claim omitted). The RP must not log into, create or merge an account for an unverified email.
2. **Merge by email**: create local account L with tester B's address. Log in through the OP as tester A's identity that carries B's address (lab OP). The RP must not attach A's `(iss, sub)` to L. Also the reverse (pre-hijack): attacker registers L with the victim's address, victim later links; after the victim takes the account, does the attacker's identity or session still work? (Pre-hijacking classes: classic-federated merge, unexpired session, trojan identifier.)
3. **Mutable claim as key** (nOAuth class): when the OP is a multi-tenant directory where users can set their own `email`, an attacker-controlled directory entry with the victim's address logs into the victim's RP account if the RP keys on `email`. Check which claim the RP matches; the immutable alternatives are `sub`/`oid`+`tid`. Proof: two tester directory users, one with the other's address, logs into the other's RP account.
4. **Two OPs, same email**: if the RP supports several providers, a login from provider 2 with provider 1's account email must not merge automatically.
5. **Linking CSRF**: logged in as tester V at the RP, in another browser as attacker A start "connect provider" and capture the callback URL (`code`, `state`) without completing it; deliver it to V's browser (your own second session). If V's account is now linked to A's OP identity, the link flow lacks session-bound `state` (see `oauth.md` client-callback binding).
6. **Identifier change**: change the local email from X to Y, then use verification, reset and linking artifacts issued for X. They must be invalid after the change (`skill_ref('web-identity', 'provisioning')`, email change).

## Step 4: issuer, mix-up and response modes

- **Issuer pinning**: if the RP performs discovery from a user-supplied identifier (`login_hint` domain, `iss` parameter, tenant selector), point it at a tester-controlled HTTPS metadata document whose `issuer` differs from the URL it was fetched at. The RP must reject the mismatch and must not follow `authorization_endpoint`/`token_endpoint` from untrusted metadata (also an SSRF vector: `skill_ref('web-injection-ssrf', 'detection-vectors')`).
- **Mix-up** (RP supports several OPs): begin login toward OP A, then complete the callback with a code issued by OP B (a tester-run lab OP). The RP must notice, via the `iss` response parameter (RFC 9207) or per-OP redirect URIs, that the response came from a different OP than the request targeted; otherwise it sends A's code and client credentials to B's token endpoint.
- **`response_mode=form_post`**: the response arrives as a cross-origin POST to the callback, so the callback endpoint must accept it without CSRF-token breakage and must still validate `state`; check that switching `response_mode` to `query`/`fragment` or `response_type` to `id_token token` does not enable a flow the RP did not intend (implicit/hybrid accepted when only code was meant).
- **Client authentication**: `private_key_jwt` assertions must have `aud` = the token endpoint/issuer, a short `exp` and a unique `jti`; test replaying an assertion twice against a lab OP. A static `client_secret` in the SPA is already an `oauth.md` finding.

## Step 5: session creation and step-up

1. The RP must create its own session after validation. Logout and password change at the RP should invalidate it, and logging out at the RP should not silently re-create a session from a live OP cookie unless that is intended.
2. If local login requires MFA, check that the OP login path does not skip it (`skill_ref('web-auth', 'cache-mfa')`, federated-account row).
3. If the RP requests `acr_values` or `max_age`, inspect the returned `acr`/`amr`/`auth_time`; the RP must reject tokens that under-assert or are older than `max_age`. Remove `acr_values` from the request: if the RP accepts a password-only token where it asked for MFA, the step-up is advisory.

## Evidence and completion

Per tested row record the mutation, the exact request, whether the RP accepted it, and the control. An accepted mutation is *accepted*; it becomes an *effect* finding only with a session for the wrong local account and one authenticated read of that account's data (`skill_ref('web-methodology', 'effect-proofs')`). Done when every Step 2 row, every Step 3 case that the RP's configuration makes reachable (state which are not) and each Step 4 item that applies to this deployment has a recorded result; created accounts and links are removed through the product afterwards.

## Severity

Baseline and caps: `skill_ref('web-methodology', 'severity')`; OAuth flow tiers sit in
`skill_ref('web-authz', 'oauth')` ("Severity"). For the identity layer:

- **Critical:** verified-email auto-linking or `nOAuth` on an OP whose email claim is not authoritative, giving
  takeover of another account; a redirect interception that yields a session for the wrong account.
- **High:** issuer or mix-up acceptance where a tester-controlled OP captures a code or session; an ID-token
  replay accepted by the API; a `private_key_jwt` assertion replay accepted twice.
- **Medium:** missing `iss`/mix-up hygiene with no attacker OP proven; an under-asserted `acr`/`amr` accepted
  without a demonstrated MFA bypass; a response-mode change accepted without an exploitable chain.
- **Low:** `at_hash`/`c_hash` omitted or unchecked outside implicit/hybrid flows; logout hygiene with no session
  takeover shown.

## False positives

- An ID token rejected only because your forged copy failed signature verification proves signature checking, not claim checking; for claim tests use a lab OP that signs the mutated claims.
- Account auto-linking by email is acceptable only when the RP trusts that OP's verified-email claim for that tenant; "merge by email" with a verified claim from a verifying consumer OP is a design choice, so report it as a risk with the OP's verification behaviour attached.
- Missing `at_hash`/`c_hash` checks matter only on implicit/hybrid flows.
