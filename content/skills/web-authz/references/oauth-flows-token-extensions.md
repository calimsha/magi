# OAuth/OIDC flows — token exchange, JWT bearer, PAR/JAR, DPoP (Steps 6–8)

Steps 6–8 of the non-code-flow OAuth/OIDC procedure; prerequisites, rules and the Step 1 inventory are in `oauth-flows-grants`. Step numbers (§) continue across the three `oauth-flows-*` references.

Companion references: `skill_ref('web-authz', 'oauth-flows-grants')`, `skill_ref('web-authz', 'oauth-flows-clients-refresh')`.

## Step 6: token exchange (RFC 8693) and JWT bearer (RFC 7523)

Fingerprint: `grant_type=urn:ietf:params:oauth:grant-type:token-exchange` (with `subject_token`, `subject_token_type`, optional `actor_token`, `audience`/`resource`, `requested_token_type`) and `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` with an `assertion`.

Token exchange (own client, own two test users A and B):
1. **Who may exchange**: exchange user A's access token for another audience with a client that should not be an exchanger. Accepted = missing client-to-exchange policy.
2. **Audience and scope widening**: request `audience`/`resource` of a backend the original token could not reach, and `scope` broader than the subject token's. The issued token must be narrowed, not widened (§2.1.1, §5: `scope` and short lifetime mitigate abuse).
3. **Impersonation vs delegation** (§1.1): impersonation yields a token indistinguishable from the user; delegation adds an `act` claim for the actor. Request the same exchange with and without `actor_token`, decode both results. Bugs: resource servers that read only `sub` and ignore `act` (an actor's audit trail and limits vanish), tokens where the *caller* can name any `subject_token` of another user it merely holds, or an `actor_token` accepted from a different principal than the caller. `may_act` on the subject token (§4.4) states who may act; check the AS enforces it rather than ignores it.
4. **Subject token validation**: exchange a token issued for another audience/issuer, an expired one, one of `subject_token_type` mismatching the real type (`access_token` vs `id_token` vs `jwt`). Each must fail; control: valid token accepted once.
5. **Chain depth**: exchange an exchanged token again; an `act` chain that grows silently, or a refresh token returned from an exchange, extends access beyond the first token's life.

JWT bearer (assertion as grant or client auth, §3): the assertion must have `iss`, `sub`, `aud` = the AS token endpoint/issuer, `exp`, and the AS should enforce `jti` one-time use. Using a lab AS or your own trusted issuer registered with the AS, mutate one condition at a time: wrong `aud`, expired `exp`, unknown `iss`, replayed `jti`, `sub` of a different user than the issuer is allowed to assert, `alg: none`/HS-with-public-key (`skill_ref('web-session', 'tokens-hsts')`). In grant use `sub` names the resource owner; in client auth `sub` must equal `client_id`; swapping these roles is the confusion bug. Do not forge assertions for a production issuer's keys.

Done when exchange and JWT-bearer have each run steps 1-5 / all mutations, or the grant is shown disabled in the Step 1 table.

## Step 7: PAR (RFC 9126), JAR (RFC 9101), JARM

Fingerprint: `request=<JWT>` or `request_uri=urn:ietf:params:oauth:request_uri:…` on `/authorize`; `pushed_authorization_request_endpoint`; `response_mode=jwt` (JARM, OpenID FAPI JARM — not an RFC).

1. **PAR required?** If metadata says `require_pushed_authorization_requests: true` (or the client is registered PAR-only), send a plain query-parameter `/authorize` request with your own client: it must be rejected. Accepted means PAR is optional and its integrity guarantee is moot.
2. **PAR endpoint auth** (§2.1): push a request with no client authentication, with a wrong secret, and with a `redirect_uri` not registered. The AS must authenticate confidential clients and validate redirect_uri like at `/authorize`; the only unauthenticated redirect registration allowed is none (§7.2).
3. **request_uri one-time use and binding** (§7.1, §7.3, §7.5): push once, use the `request_uri` twice (second must fail); use it from a different `client_id`; use after `expires_in`; compare its length/entropy over 5 samples. Swapping a lower-assurance request_uri for the original is the §7.5 attack; check `state`/PKCE/`nonce` live inside the pushed request.
4. **Parameter precedence**: put `redirect_uri=https://attacker.example/` (an owned host) alongside a valid `request_uri`/`request`. Only the pushed/signed values may count; query parameters must not override or add to them (JAR §6.3 parameter assembly).
5. **JAR signature**: with a lab AS/own client, send an unsigned request object (`alg: none`), one signed by a different key, an expired/`aud`-mismatched one, and a `request` for a client registered to require signed objects. Each must fail.
6. **Request-object fetch SSRF** (JAR §5.2.3): AS that fetches an arbitrary `request_uri` (https URL, not the PAR URN) from `/authorize`: point it at an interactsh/Collaborator URL on an owned listener; a callback from the AS is the proof. Stop at the canary (`skill_ref('web-injection-ssrf', 'detection-vectors')` for the follow-up; metadata/internal reads need their own gate).
7. **JARM/response signing**: where `response_mode=jwt`, the client must verify signature, `iss`, `aud`, `exp` and `state` of the response JWT. Replace it with an unsigned/self-signed JWT at your own callback; a client that accepts it fails validation. Also check the AS returns `iss` (RFC 9207) on plain responses (mix-up defence in `oidc.md`).

Done when PAR-required enforcement, request_uri reuse, precedence and signature checks each have a result, and the §5.2.3 fetch is either canary-confirmed or shown not to fetch.

## Step 8: DPoP (RFC 9449)

Fingerprint: `DPoP:` request header (JWT, `typ: dpop+jwt`, `jwk` in header), `token_type: DPoP` in the token response, `cnf.jkt` in the access token or introspection, `Authorization: DPoP <token>` at the resource server.

Use your own client with two DPoP keys K1 (the one bound) and K2 (an attacker key). Checks from §4.3 and §7, one change per attempt, control = the correctly bound request succeeds once:

| Test | Secure result |
|---|---|
| Token issued to K1 presented with a proof signed by K2 | reject (`cnf.jkt` mismatch) |
| Bearer-style `Authorization: Bearer <dpop-bound token>` without a proof | reject at resource server (§7.2) |
| Proof reused for another method (`htm`) or URL (`htu`) | reject |
| Proof without `ath`, or `ath` of another token | reject (§7) |
| Same proof (`jti`) replayed twice inside the freshness window | AS/RS tracks `jti` or uses a server `nonce` (§8, §9); report an unlimited replay window as low risk with the measured window |
| `iat` far in past/future | reject outside the window |
| `typ` other than `dpop+jwt`, `alg: none`, symmetric alg, private key in `jwk` | reject |
| Two `DPoP` headers | reject |
| Authorization-code or refresh request without proof when the client is DPoP-bound | reject; a refresh token redeemable without the key defeats binding for public clients |

DPoP at the token endpoint only constrains the token if the resource server enforces it; check both. A DPoP-capable AS that also issues unbound bearer tokens to the same client on request is a downgrade. Done when each row has a result on both AS and RS.
