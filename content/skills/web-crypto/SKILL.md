---
name: web-crypto
description: "Test web TLS, padding oracles, unencrypted data exposure and cryptographic algorithms, keys and password-hashing parameters. OWASP WSTG Weak Cryptography testing (WSTG-CRYP-01 through 04) — TLS/SSL configuration review (protocol/cipher weaknesses, certificate validity, implementation CVEs, mixed content, HTTP-to-HTTPS redirect gaps), padding oracle detection and exploitation (CBC bit-flipping, error/timing side-channels), sensitive data sent over unencrypted channels, weak cryptographic primitive identification (algorithm/mode/key-length/IV/PBKDF2-iteration checks) via source review, and JWE token and key-management checks from outside. Use when reviewing how the target protects data in transit or at rest via crypto."
cwe: [CWE-203, CWE-319, CWE-326, CWE-327, CWE-916]
---

# Web Crypto — Weak Cryptography Testing

Confirm scope before running anything active.

## Method

1. **Transport first** (`references/transport.md`): protocol versions, cipher/weak-hash exposure, cert validity, mixed content, redirect gaps. A tool pass (`testssl.sh`/`sslscan`) plus reading the flags it reports.
2. **Cleartext hunt** (CRYP-03, same reference) — sensitive values (credentials, tokens, personal data) on non-TLS paths: check every form/action URL, API endpoints, and any `http://` redirect hop in an authed flow.
3. **Opaque-value triage** (`references/primitives.md`) — for every token/cookie/encoded blob the app issues: identify the format (encoding vs encryption vs hash), then attack the weakest layer found (predictable structure → `web-session`'s token analysis; weak primitive → the primitive checklist; padding-oracle-shaped CBC value → the oracle procedure).
4. **Primitive review** (same reference) — gray-box/source: algorithm/mode/key-length/IV/PBKDF2 iterations, plus hash-identification when a hash is in hand (mode table for offline cracking).
5. **Stop rule** — a value that is well-formed, randomized, authenticated (AEAD/HMAC), and from a CSPRNG is *done*: record the control working.

## Using the references

| Area | Reference |
|---|---|
| An old protocol, cipher or bad certificate (CRYP-01), a form, API or redirect hop on `http://` (CRYP-03) | `references/transport.md` |
| A blob that decodes to a multiple of 8 or 16 bytes (padding oracle, CRYP-02), ECB, MD5 or a hash in hand (CRYP-04), a five-part token (JWE: `alg` downgrade, `epk`, `zip`), a published JWKS (rotation, environment separation) | `references/primitives.md` |

## Next steps

A confirmed padding oracle or weak-crypto session token feeds directly into `web-session` (forging/tampering the resulting token) and `web-auth` (if the primitive protects credentials directly). `web-methodology` covers the overall WSTG framework and report structure.
