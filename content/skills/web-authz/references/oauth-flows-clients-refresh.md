# OAuth/OIDC flows — refresh tokens, DCR, native apps, CIBA, judgement (Steps 9–12)

Steps 9–12 plus false-positive judgement and the evidence/completion criterion for the whole `oauth-flows-*` procedure; prerequisites and Step 1 inventory are in `oauth-flows-grants`. Step numbers (§) continue across the three references.

Companion references: `skill_ref('web-authz', 'oauth-flows-grants')`, `skill_ref('web-authz', 'oauth-flows-token-extensions')`.

## Step 9: refresh tokens: rotation, reuse detection, binding (RFC 9700 §4.14)

Public-client refresh tokens MUST be sender-constrained or rotated (§2.2.2). With your own test user:
1. Refresh once (RT1 → AT2+RT2). Replay RT1: must fail (`invalid_grant`).
2. **Reuse detection**: after the failed RT1 replay, present RT2. A compliant AS has revoked the whole grant, so RT2 fails too (§4.14.2). RT2 still working means rotation without theft detection.
3. **Concurrency tolerance**: some servers allow a short grace window for retries; measure the window with two refreshes inside 2 s once, never a loop.
4. **Binding**: redeem a refresh token with another `client_id`; with a stripped or reduced scope (must narrow, never widen: request extra `scope`); after password change, logout and consent revocation the family must die.
5. **Lifetime**: absolute and idle lifetimes present? A refresh token with no expiry for a public client is reportable with its observed age.
6. Done when steps 1-4 each have a result; revoke and delete the test grant afterwards.

## Step 10: dynamic client registration (RFC 7591)

Fingerprint: `registration_endpoint` in metadata; Keycloak/others may expose it under `/clients-registrations/…` (verify).

1. **Open registration**: `curl -s -X POST $REG -H 'Content-Type: application/json' -d '{"client_name":"client","redirect_uris":["https://owned.example/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none"}'` with no credentials. 201 creates a client (`state-change`: register fixture, delete it afterwards through the registration management API or admin console). Compare with an initial-access-token-required control.
2. **Over-powerful metadata**: register with `grant_types` including `client_credentials`, `password`, `implicit`, `urn:ietf:params:oauth:grant-type:token-exchange`, and with `scope` beyond default; AS "MAY" reject combos (RFC 7591 §5). Check whether an auto-registered client skips the consent screen (trusted/first-party flag) or is treated as pre-approved.
3. **Self-asserted identity**: registering `client_name` of a real product with its logo. The AS must treat metadata as self-asserted (§5) and the consent screen should warn for unverified dynamic clients; a screen that shows the spoofed name with no warning is the phishing primitive (consent-lure exercises are operator-approved only). Then test whether remembered consent is keyed on the name: with your own test user, approve one client, register a second under the same `client_name` with your own redirect address and the same scope, and open its authorization link as that user. A `code` with no consent screen is the finding, if a third client under an unused name does show the screen (else it is point 2). Registering is `state-change`: delete the clients you registered and revoke the grants afterwards.
4. **URL fields and SSRF**: set `logo_uri`, `jwks_uri`, `sector_identifier_uri`, `policy_uri`, `tos_uri`, `client_uri` and `request_uris` to an owned OOB canary URL. An HTTP/DNS callback from the AS at registration or at the consent page is a server-side fetch (SSRF). Each field separately, so the proof names the field. Serve a marker at the canary and request the logo the consent page shows for your client (such as `…/client/<client_id>/logo`): the marker in that answer makes `logo_uri` a full-read SSRF (what to read next, under its own gate: `skill_ref('web-injection-ssrf', 'metadata-endpoints')`). Control: the same URLs to an unreachable owned name produce an error rather than silent acceptance. Stop at the canary (`skill_ref('web-injection-ssrf', 'detection-vectors')`). RFC 7591 §5 notes that user-displayed URLs (`logo_uri`, `tos_uri`, `policy_uri`, `client_uri`) can hold malicious content; test that `javascript:`/`data:` schemes are rejected and the value is escaped in the consent HTML (`skill_ref('web-xss', 'stored')` if it is stored and rendered).
5. **Redirect URI rules**: registration must require TLS/loopback/private-scheme URIs (§5); try `http://` non-loopback, wildcards, `javascript:`, an owned lookalike host of a real client's domain. Then run the `oauth.md` redirect_uri tests against the new client.
6. **Management**: registration access token (RFC 7592) held by the client: confirm one client's token cannot read or modify another's registration.
Done when open registration is classified, every URL field has a canary result, and created clients are deleted.

## Step 11: OAuth for native apps (RFC 8252)

1. **Redirect type**: loopback (`http://127.0.0.1:{port}/…`, §7.3; AS must accept any port; `localhost` is NOT RECOMMENDED), private-use scheme (`com.example.app:/cb`) or claimed `https` (preferred, §7.2). Read it from the app (manifest `intent-filter`, `Info.plist` `CFBundleURLTypes`, associated domains / `assetlinks.json`, `apple-app-site-association`).
2. **Custom-scheme hijack**: another app can register the same private-use scheme and receive the code. Without PKCE the code is usable; with PKCE it is not. Prove on a test device by installing your own app declaring the same scheme and logging the received URI (code only; use own test account; mobile proof stays in the lab device). Verify the AS requires PKCE for this client (`oauth.md` downgrade list) and that claimed-https redirects have valid `assetlinks.json`/AASA files (broken file = no OS verification, fall back to a chooser).
3. **Loopback**: with a sibling local process able to bind first or a port left open, can it receive the redirect? Client must listen only on loopback, only during the flow, and `state` must be checked (§8.3, §8.9). On the AS: the loopback redirect rule must match path and allow only the port to vary; a registered `http://127.0.0.1/cb` that also accepts `http://127.0.0.1.attacker.example/cb` or another path is a redirect_uri finding.
4. **Embedded user agent** (WebView): login page in an in-app WebView exposes credentials to the app and defeats SSO/WebAuthn (§8.12); note it, do not exploit it on third-party apps.
5. **Client secrets and identity**: a native app is a public client (§8.4–8.5); an embedded static secret is no identity proof (§8.6). AS that auto-approves consent for a "previously approved" native client_id without proof of identity makes a copied client_id enough.
Done when redirect type, PKCE enforcement and the redirect_uri match rule are each recorded.

## Step 12: CIBA (brief)

OpenID Connect CIBA Core 1.0: client posts `login_hint`/`id_token_hint`/`login_hint_token`, `scope`, `binding_message` to `backchannel_authentication_endpoint`, gets `auth_req_id`, and polls (poll mode) or is notified (ping/push). Checks with own client and test user: (a) client can start CIBA for *any* user by `login_hint` (consent push goes to that user: send to owned test users only, `state-change`, user-visible); (b) `auth_req_id` entropy and expiry; (c) polling faster than `interval` gets `slow_down`; (d) the approval prompt shows `binding_message` and the client's name; blank prompts permit consent-spam/fatigue (an MFA-fatigue-style `noise`, assess from one request only); (e) ping/push mode `client_notification_endpoint` with the same SSRF canary test as Step 10. Done when each point has a recorded result or CIBA is absent from metadata.

## False positives and judgement

- A disabled-grant error from a client that is not yours says nothing about your client; always repeat on your own client.
- Device flow, token exchange and client credentials are legitimate grants. Report them only with the missing control attached (flow enabled where unneeded, no rate limit, scope widening, MFA skipped), not for existing.
- `authorization_pending`/`slow_down` behaviour is protocol-correct; only an AS that ignores `interval`, issues short codes, or never throttles is a finding.
- DPoP proof replay inside the freshness window is expected unless a nonce is required (§8/§9); rate it low and say so.
- RFC 9700 "SHOULD NOT" (implicit) and "MUST NOT" (ROPC) are baseline gaps; severity depends on what the grant reaches (MFA skipped, tokens in logs) shown by an effect proof (`skill_ref('web-methodology', 'effect-proofs')`).
- Setting names in Entra, Okta, Auth0 and Keycloak change per release; quote the UI/metadata you observed.

## Evidence and completion

Record per grant: the request, response (secrets masked), the control, owned client/account used, gate or approval id for any state change or lure, and the cleanup performed (clients deleted, grants and tokens revoked). Done when the Step 1 table is complete, every grant the AS allows has its section's completion criterion met, and every created client/account/grant is removed.
