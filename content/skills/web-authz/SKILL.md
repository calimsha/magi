---
name: web-authz
description: "Test web access control, IDOR, privilege escalation, path traversal, OAuth/OIDC login flows and SAML assertion validation. OWASP WSTG Authorization Testing (WSTG-ATHZ-01–05) — path traversal / LFI/RFI, authorization schema bypass (forced browsing, horizontal/vertical access, X-Original-URL/X-Forwarded-For tricks), privilege escalation (parameter/role/IP manipulation), IDOR, full OAuth2 testing (deprecated grant types, redirect_uri validation, code injection, PKCE downgrade, consent CSRF, client-secret/token-storage weaknesses), OIDC relying-party validation (ID-token iss/aud/nonce, email_verified and account-linking takeover, mix-up), middleware-layer authorization bypass (Next.js x-middleware-subrequest), and SAML SSO (signature-stripping, XML Signature Wrapping XSW1-8, comment injection, XXE/XSLT, assertion replay, Audience/Recipient/InResponseTo, RelayState, SAMLRaider). Use once authenticated (or with two accounts of different roles) to test whether access control is enforced server-side."
cwe: [CWE-22, CWE-98, CWE-347, CWE-352, CWE-639, CWE-862, CWE-863, CWE-918]
---

# Web Authz — Authorization Testing

Confirm scope before running anything active. Most tests need **two accounts** (same role and/or different roles) with independent active sessions; set them up first. Creating an account is `state-change` per `rules/core.md` §2 (raise the gate first where it blocks, and register the account with `record_fixture` before creating it); record a self-created account with `record_cred` `test_account: true` and `fixture: "fx-N"`: where its creation was approved it is in use from the coordinator's next pass, else after its `account` gate. Use only the test accounts your brief names and those you created, never a real user's.

Each account's session headers are a file under `loot/` you record as a `token` derived from the account (`record_cred`, `derived_from`), and the runs as the accounts come before any hand test: `pipeline_start` of `app-inputs-as` with each `account` first, then of `app-access` with each. Its `access.tsv` says who got another's record (`skill_ref('web-recon', 'input-tables')` § access.tsv); what that section says no table settles is yours by hand.

## Scope

- **Path traversal / inclusion** — path traversal, local & remote file inclusion.
- **Authorization schema bypass** — forced browsing, horizontal/vertical access, `X-Original-URL`/`X-Forwarded-For` header tricks.
- **Privilege escalation** — parameter/role/IP manipulation; insecure direct object references (IDOR).
- **OAuth2** — deprecated grant types, credential leakage, authorization-server weaknesses (redirect_uri validation, code injection, PKCE downgrade, consent CSRF, token lifetime), OAuth client weaknesses (exposed secrets, improper token storage, access-token injection).
- **OAuth/OIDC flows beyond authorization code** — device authorization grant (user_code entropy, `verification_uri_complete`, operator-approved device-code phishing), client credentials, ROPC and implicit still enabled, token exchange (RFC 8693) and JWT bearer (RFC 7523), PAR/JAR/JARM, DPoP, refresh-token rotation/reuse detection, dynamic client registration abuse, native-app redirects (RFC 8252), CIBA.
- **SAML SSO injection** — invalid-signature/signature-stripping bypass, XML Signature Wrapping (XSW1-8), comment injection in NameID/attributes, XXE + XSLT-transform abuse, SAMLRaider/XSW Burp testing.

## Using the references

| Area | Reference |
|---|---|
| A parameter naming a file, page or template: path traversal, file inclusion (ATHZ-01); static files an application server serves itself (SOGo webmail), where a backslash may climb | `references/path-traversal.md` |
| An ID to swap (IDOR, ATHZ-04), a role or admin flag the client sends (ATHZ-03), a `403` a header, method, `Referer` or path variant may pass (ATHZ-02), checks only in a middleware/proxy layer (Next.js `x-middleware-subrequest`) | `references/access-control.md` |
| A redirect carrying `client_id`, `redirect_uri` or `state` (OAuth 2.0, ATHZ-05), a callback that redirects to the `Referer` on error, a provider that takes extra response types, a login request posting the provider's email next to its token | `references/oauth.md` |
| `grant_types_supported` beyond the code flow: device code (RFC 8628), client credentials, ROPC, implicit. Steps 1–5, open first | `references/oauth-flows-grants.md` |
| Token exchange, a JWT sent as grant or client assertion, `request`/`request_uri` objects (PAR/JAR/JARM), `DPoP` headers. Steps 6–8 | `references/oauth-flows-token-extensions.md` |
| Refresh tokens, a `registration_endpoint`, a native app's custom-scheme or loopback redirect, CIBA. Steps 9–12 | `references/oauth-flows-clients-refresh.md` |
| Login by `id_token` or social account (OIDC, ATHN-13): claim validation, `email_verified` and account-linking takeover, issuer mix-up, `form_post`, `acr`/`max_age` step-up | `references/oidc.md` |
| A `SAMLResponse` (ATHN-11): signature wrapping/stripping, parser and canonicalisation splits and a signed element nested in a forged assertion (open when wrapping is rejected), replay, Audience/Recipient/InResponseTo, RelayState | `references/saml.md` |

## Next steps

An IDOR or vertical-bypass finding often exposes data covered by `web-session` (whose session/token was reused) or feeds `web-business-logic` (workflow-state bypass via the same gap). A SAML XXE finding escalates via `web-injection-xml`'s XXE methodology (blind/OOB exfiltration). `web-methodology` covers the WSTG framework and report structure.

- The identity provider is Keycloak (`/realms/`) or CAS (`/cas/login`) → `skill_ref('external-methodology', 'product-front-doors')`.
- An action is allowed on an integrity token, an App Attest field or Telegram `initData` the client sends → `skill_ref('mobile-methodology', 'server-trust-signals')`.
