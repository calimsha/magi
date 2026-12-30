# OAuth/OIDC flows beyond authorization code: device, client credentials, ROPC, implicit, token exchange, JWT bearer, PAR/JAR, DPoP, refresh rotation, DCR, native apps

`references/oauth.md` covers the authorization-code flow (redirect_uri, code injection, PKCE, consent, client secrets/storage) and `references/oidc.md` covers the relying party. This file covers every other grant and extension an authorization server (AS) or client may expose. Baseline is RFC 9700 (OAuth 2.0 Security BCP). Items marked **(verify)** are vendor behaviour to confirm on the target.

## Prerequisites and rules

- Own test clients and test accounts only (`record_fixture` before creating a client or account, `record_cred` `test_account: true` with its `fixture: "fx-N"`; `rules/core.md` §2). Registering a client, minting tokens for your account and consenting are `state-change`; remove what you created at the end through the product.
- Probe from your **own** account and **own** client. A grant that "works" for a real client_id with a stolen secret is a `cred-use` matter, not a test step.
- Social-engineering steps (device-code phishing, consent lures) run only as a consented exercise: the operator approves with `gate_request(kind="operator", next_step=…)` naming the lure, the target user (an owned test user) and the delivery channel. Without approval, prove the weakness with your own two sessions (one "device", one "user") and stop.
- Listener ports for redirect catchers or request_uri hosts go through `listener_request`; use OOB canaries (interactsh/Collaborator) as the proof of server-side fetches, never internal data.

## Step 1: inventory what the AS allows

1. Fetch metadata: `curl -s https://AS/.well-known/openid-configuration` or `/.well-known/oauth-authorization-server` (RFC 8414). Record `grant_types_supported`, `response_types_supported`, `response_modes_supported`, `device_authorization_endpoint`, `pushed_authorization_request_endpoint`, `require_pushed_authorization_requests`, `registration_endpoint`, `dpop_signing_alg_values_supported`, `token_endpoint_auth_methods_supported`, `authorization_response_iss_parameter_supported`, `backchannel_authentication_endpoint`.
2. Metadata states what the AS *can* do; per-client settings decide what **your** client may do. Test each grant against your own client and any public client_id seen in the app (a client_id is not secret); the grant a client uses in its own app flow is not the set it is *allowed*.
3. Completion: a table of grant × client (own client, app's public client) × accepted/rejected, each from a real request, before going into the per-grant steps.

Grant probe shape (token endpoint; swap `grant_type` and parameters; compare the error):

```bash
curl -s https://AS/oauth/token -d grant_type=password -d client_id=$CID -d username=$TESTUSER -d password=$TESTPASS -d scope=openid
# unsupported_grant_type / unauthorized_client = disabled for this client; invalid_grant / token = enabled
```
`invalid_client` means the client auth failed first and says nothing about the grant; retry with a valid client. Control: the same request with the grant the client really uses succeeds.

## Step 2: device authorization grant (RFC 8628)

Fingerprint: `device_authorization_endpoint` in metadata, a "sign in on another device" screen, `verification_uri` on a `/device` or `/devicelogin` page, `grant_type=urn:ietf:params:oauth:grant-type:device_code`.

1. **Allowed to this client?** Request a code with your own client:
   ```bash
   curl -s https://AS/oauth/device/code -d client_id=$CID -d scope="openid profile"
   # -> device_code, user_code, verification_uri, [verification_uri_complete], expires_in, [interval]
   ```
   Accepted for a web or confidential client (never meant to run on a TV/CLI) is the "client allowed flows" finding: enable device flow per client only where needed. Where the AS has a flow switch (e.g. Keycloak's client capability "OAuth 2.0 Device Authorization Grant", Entra's "Allow public client flows") compare with the app's real needs (verify per vendor UI).
2. **Polling and interval** (§3.4/§3.5): poll with `grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code=…&client_id=…`. Expected: `authorization_pending` until approval, `slow_down` when polling faster than `interval` (default 5 s if absent; each `slow_down` adds 5 s), `access_denied`, `expired_token`. Send 6 requests in 3 s once: the AS should return `slow_down`, not process them silently. Do not loop beyond that (`noise`).
3. **user_code entropy and attempt limits** (§5.1, §6.1): collect ~10 of your own user_codes. Record alphabet, length, separator and TTL (`expires_in`). The RFC's worked example is an 8-character base-20 code (`BCDFGHJKLMNPQRSTVWXZ`, about 34.5 bits) which is only acceptable with tight rate limiting and short validity. Then submit 5-10 wrong codes at the verification page from one session: expect throttling or lockout of the page; none after a handful of failures is a finding with the measured length/alphabet attached. Do not attempt to brute force a real code space; extrapolation from the measured space and observed limit is the proof. Brute-forcing a user_code lets an attacker approve *their own* grant onto a victim's pending device, which is a different harm from stealing a token (§5.1).
4. **device_code** must be high entropy (§5.2): record length and encoding; a short or sequential value is a finding.
5. **verification_uri_complete abuse** (§3.3.1, §5.4 remote phishing): with a complete URI the user never types or compares the code. Check what the verification page shows before approving: client name, a prompt to confirm the code displayed on the device, device/location hints. A page that approves straight from the pre-filled link with no confirmation, or that shows only the user's own account name, makes the link a phishing primitive. Also check that `user_code` in the URL does not leak via `Referer` to third-party resources on that page.
6. **Phishing exercise (operator-approved only)**: the lure is "a device code started by the attacker, approved by the victim on the real AS page", yielding the victim's tokens to whoever holds the `device_code`. With an approved exercise: start the flow with your own client, send the `verification_uri_complete`/code to an owned test user via the approved channel, let that user approve, poll from your side, and prove with one authenticated read for that user (`/userinfo` or a harmless `/me`). Without approval, approve it yourself from a second browser session as the test user. Microsoft Entra specifics (real `devicelogin` page, MFA done by victim, Conditional Access "authentication flows" control) live in `skill_ref('cloud-azure-methodology', 'initial-access')` and `skill_ref('cloud-azure-methodology', 'ca-device-bypass')`; do not duplicate the Entra tooling here.
7. **Negative controls**: a code redeemed after `expires_in` returns `expired_token`; a `device_code` presented with a different `client_id` is rejected; a user_code approved once cannot be approved again by another account; tokens returned carry only the scopes shown on the approval screen.

Evidence: the request/response pairs, measured code format, the throttle observation, the approval page screenshot (no code of a real user). Cleanup: revoke the issued tokens (`/revoke`, RFC 7009) and delete the grant from the test account's authorised apps. Done when steps 1-5 each have a recorded result and step 6 is either executed under approval or recorded as not approved.

## Step 3: client credentials (RFC 6749 §4.4)

1. **Secret in a public client**: search SPA bundles, mobile app packages (apktool/jadx strings), source maps and config endpoints for `client_secret`, `client_id` next to a long random string, or an `Authorization: Basic` constant. A secret shipped in a public client is already a finding (see `oauth.md`). Prove it is live only with your own client, or, if the secret belongs to the app, by a single `client_credentials` request **after** a `cred-use` approval; a 200 with a token is the proof, and the token is not used further than one harmless read.
2. **Scope over-grant**: with your own confidential client, request more than registered: `-d scope="admin read write offline_access"`. Compare granted `scope` in the response with the client's registration. A client that gets scopes it was not assigned, or a wildcard/`*` audience, is the finding. Test `audience`/`resource` (RFC 8707) set to another API.
3. **Token meaning**: a `client_credentials` token has no end user. Decode it (opaque tokens: introspect, RFC 7662) and check the resource server does not treat a missing `sub`/user as "all users" or accept the token on user-scoped endpoints with a caller-supplied user id (`skill_ref('web-authz', 'access-control')` for the IDOR follow-up).
4. **Client auth strength**: compare `token_endpoint_auth_method`; confirm a wrong secret is rejected and that `client_secret_basic`/`client_secret_post` both being accepted is intended. Done when every confidential client you can reach has had steps 2-3 run once.

## Step 4: resource owner password grant still enabled (RFC 9700 §2.4: MUST NOT be used)

1. Run the grant probe from Step 1 with a **test account** and your own client. Success means the client can collect passwords directly.
2. **MFA bypass** (the high-impact case): enable MFA on a test account, then request `grant_type=password`. A token without any second factor is a finding: ROPC cannot carry multi-step authentication (§2.4). Record whether Conditional Access/risk policies were evaluated; for Entra see `skill_ref('cloud-azure-methodology', 'entraid-enumeration-tokens')` (ROPC, FOCI).
3. **Lockout interplay**: ROPC is a password-guessing oracle that may bypass the web login's rate limits; test with two attempts on your own account, never spray (`noise`, lockout risk). Compare the response for a wrong password versus a non-existent user for enumeration.
4. Done when the grant is classified for every client you tested, including the MFA-enabled case.

## Step 5: implicit flow still enabled (RFC 9700 §2.1.2: SHOULD NOT)

1. Request `response_type=token` (and `id_token token`, `id_token`) with your own client; `unsupported_response_type`/`unauthorized_client` means it is off. Controls: `response_type=code` works.
2. If tokens return in the **fragment**, check leakage paths from RFC 9700 §4.2-§4.3: the callback page loading third-party scripts/images (a `Referer` carries no fragment, but a client that copies the fragment into a query/redirect does leak it), token in browser history, `location.hash` written to logs/analytics, redirect chains where the AS appends the fragment to an open redirect on the client.
3. Access-token injection and token-for-wrong-user substitution are in `oauth.md`; a client that accepts an implicit token without `state`/`nonce` is the observable bug. Done when implicit/hybrid acceptance is recorded per client and each leakage path has a yes/no from the captured flow.

Companion references: `skill_ref('web-authz', 'oauth-flows-token-extensions')`, `skill_ref('web-authz', 'oauth-flows-clients-refresh')`.
