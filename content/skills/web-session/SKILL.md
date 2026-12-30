---
name: web-session
description: "Test web session tokens, cookies, fixation, CSRF, expiry, logout, session puzzling and JWT signature, claim or key-header (jku/x5u/jwk) validation flaws. OWASP WSTG Session Management Testing (WSTG-SESS-01 through 11) — session token structure/randomness analysis (insecure-randomness catalogue: GUID/UUID version identification, MongoDB ObjectId's predictable timestamp+counter structure, PHP uniqid()/mt_rand() seed weaknesses, reverse-engineering an unknown custom token algorithm), cookie attribute review (Secure/HttpOnly/SameSite/Domain/Path/__Host-/__Secure- prefixes), session fixation, exposed session variables in transit, CSRF, logout functionality and SSO single-value session artifacts, session timeout, session puzzling (variable overloading), session hijacking via HSTS gaps, JSON Web Token attacks (alg:none, weak HMAC key cracking, RS/HS key confusion, kid header injection), and concurrent session handling. Use once authenticated to test how the session/token itself is generated, scoped, transmitted, and terminated."
cwe: [CWE-330, CWE-347, CWE-352, CWE-384, CWE-598, CWE-613, CWE-614, CWE-1004]
---

# Web Session — Session Management Testing

Confirm scope before running anything active. Several tests here (fixation, hijacking) work best with **two accounts** and, ideally, two separate browsers/machines to reduce false positives from device-fingerprinting checks.

## Using the references

| Area | Reference |
|---|---|
| A session token with visible structure (SESS-01), one alive after logout (SESS-06) or long idle (SESS-07), several at once (SESS-11); any reset or invitation token that looks time-ordered (v1 UUID, ObjectId) | `references/lifecycle.md` |
| Cookie attributes (SESS-02), fixation (SESS-03), exposed variables (SESS-04). Open too when a cookie is echoed back, a WAF or proxy fronts another stack, a sibling subdomain can be scripted, or protection rests on `HttpOnly` or `__Host-`: parser differences, cookie sandwich, prefix bypass, cookie tossing | `references/cookies-fixation.md` |
| A state change that needs only the cookie, also where a token, a `Referer` check or `SameSite` seems to stop it (CSRF, SESS-05); a session variable one page sets and another trusts (SESS-08) | `references/csrf-puzzling.md` |
| A token starting `eyJ` (JWT, SESS-10): claim (`iss`/`aud`/`exp`) and statelessness checks, DPoP, `alg`/`kid`/`jwk`/`jku`/`x5u` header attacks, gated HMAC cracking; HSTS missing on the host or a subdomain (SESS-09) | `references/tokens-hsts.md` |

## Next steps

A forged JWT or hijacked session feeds directly into `web-authz` (what that session can now access); CSRF findings often pair with `web-client-side` (clickjacking can force the CSRF click) or a chained XSS from `web-xss`. A "remember me" cookie that decodes to a user name and a hash: `skill_ref('web-auth', 'reset-recovery')`. WSTG overall framework and report structure: `web-methodology`.
