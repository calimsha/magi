---
name: web-auth
description: "Test web login, password reset, MFA and passkeys/WebAuthn for credential, lockout, recovery, MFA-binding and authentication bypass flaws. OWASP WSTG Authentication Testing (WSTG-ATHN-01 through 10 and 12; SAML and OIDC relying-party testing live in web-authz) — default/predictable credentials, weak account lockout and CAPTCHA bypass, authentication schema bypass (parameter tampering, session ID prediction, SQLi, PHP loose-comparison/magic-hash tricks), remember-me/browser-cache credential leakage, password policy weaknesses, weak security questions, password reset/change functionality flaws (token entropy, host header injection, re-auth bypass), weaker auth in alternative channels, bounded rate-limit and throttle bypass, magic-link login, multi-factor authentication bypass (step-skipping, OTP-to-user binding, response tampering, TOTP window and reuse, enrollment/disable hijack, client-cert issues), and WebAuthn/passkey ceremony validation (challenge, origin/RP ID, credential/userHandle binding, fallback and recovery). Use when testing the login, password-reset, and MFA mechanisms directly."
cwe: [CWE-287, CWE-307, CWE-521, CWE-525, CWE-640, CWE-1392]
---

# Web Auth — Authentication Testing

Confirm scope before running anything active: lockout/brute-force testing risks locking real accounts; use a disposable test account and run lockout tests last. Test IDs follow the WSTG master checklist pinned in `skill_ref('web-methodology', 'reporting-and-standards')` (ATHN-01 is Default Credentials; ATHN-02 in v4.2); cite title plus ID. v4.2's ATHN-01 (credentials over an encrypted channel) is in `web-crypto`'s unencrypted-channel test.

## Using the references

| Area | Reference |
|---|---|
| Before the login, without an account: enumeration through responses, lockout and rate limits as the pages state them, the reset flow, MFA offered, registration and identity provider | `references/pre-login.md` |
| A known product's login (default creds, ATHN-01), a `429`, CAPTCHA or lockout (ATHN-02) and its bounded throttle bypass, password policy (ATHN-06) | `references/credentials-lockout.md` |
| A post-login page that answers without a session (ATHN-03), a mobile, API or legacy login beside the main one (ATHN-09), a client certificate asked for or forwarded by a proxy | `references/bypass.md` |
| "Forgot password" (ATHN-08), "remember me" (ATHN-04), a security question (ATHN-07), a login link or code by mail | `references/reset-recovery.md` |
| A second step after the password, factor enrolment, backup codes (MFA, ATHN-10); pages readable with Back after logout (ATHN-05) | `references/cache-mfa.md` |
| A passkey or security-key login, `navigator.credentials` calls (ATHN-12): challenge, origin/RP ID, `userHandle`/credential binding, fallback and recovery; passkey responses left in a Windows event log | `references/passkeys-webauthn.md` |
| A `SAMLResponse` (ATHN-11), an `id_token` or social login (ATHN-13) | `skill_ref('web-authz', 'saml')`, `skill_ref('web-authz', 'oidc')` |

## Next steps

Auth bypasses chain into `web-authz` (what the bypassed session can access) and `web-session` (token/cookie handling once "authenticated"; JWT key-header and claim tests are there). Email-ownership proof, email-change and pre-account hijacking: `web-identity`. Injection payloads live in `web-injection-sqli` and `web-injection-other`. `web-methodology` covers the overall WSTG framework and report structure.

- The login page is a product's (Keycloak `/realms/`, CAS `/cas/login`, a file-transfer, remote-support or mail-gateway portal) → `skill_ref('external-methodology', 'product-front-doors')`.
- MFA or passkeys hold, but device codes, a weaker method or a helpdesk reset stay open → `skill_ref('phishing-methodology', 'identity-lures')`.
- A mobile app signs in with an integrity token, App Attest, a passkey or Telegram `initData` → `skill_ref('mobile-methodology', 'server-trust-signals')`.
