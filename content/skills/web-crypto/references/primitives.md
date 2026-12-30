# Cryptographic Primitives — Padding Oracle & Weak Algorithms

## Padding Oracle (WSTG-CRYP-02)

Objective: find a decrypt-and-reveal-padding-validity endpoint (typically client-side encrypted state: session blobs, tokens) that leaks whether decrypted padding was well-formed, enabling plaintext recovery and forgery without the key.

**Candidate identification**: parameter values that look random and base64-decode to an exact multiple of a common block size (8 or 16 bytes), consistently across samples (different sessions, or the same value after tampering).
```
Dg6W8OiWMIdVokIDH15T/A== → base64-decodes to 16 raw bytes → block-cipher candidate
```
One such value built from input you send, beside another that identifies you: test the application's own encryption as an
oracle first, `skill_ref('web-business-logic', 'validation-integrity')`.

**Confirming the oracle** — a block-cipher value typically carries the IV prepended: for plaintext length `p` and block size `n`, block count `b = ceil(p/n)`, total encoded length `y = (b+1)*n`. Flip the last bit of the second-to-last block (byte `y-n-1`), re-encode, resend; separately flip the last bit further back (byte `y-2n-1`), resend. Elicit **three distinguishable response states**: (1) decrypts fine, coherent data; (2) decrypts, garbled data trips an application-logic error; (3) decryption fails on padding. State (3) distinguishable from (1)/(2) by *any* signal (exception text, response body/length, timing) confirms the oracle.
```
ASP.NET: System.Security.Cryptography.CryptographicException: Padding is invalid and cannot be removed.
Java:    javax.crypto.BadPaddingException
```
A **secure** implementation collapses all three states into `ok`/`failed` with no side channel. Gray-box: confirm ciphertext integrity is checked via HMAC or an authenticated mode (GCM/CCM) before any decrypted content is used, and every post-decryption error path is handled identically.

Tools: PadBuster, Poracle, python-paddingoracle, Bletchley.

### Known padding-oracle classes (where to look first)

| Class | Where it appears | Notes |
|---|---|---|
| **ASP.NET request validation / WebResource.axd-style encrypted paths** | ASP.NET apps exposing `WebResource.axd`/`ScriptResource.axd`/`WebPartConnections`-style `?t=`/`?d=` parameters | historically a script-resource oracle; the `CryptographicException` above is the tell in a verbose build |
| **Encrypted viewstate (ASP.NET `__VIEWSTATE` with `<machineKey>` decryption but no integrity MAC)** | any ASP.NET WebForms page | bit-flip the viewstate; a padding error in a response is the oracle. Absent MAC is its own `code-audit`/finding class |
| **Encrypted-cookie session blobs** (Java/PHP/Ruby "encrypted session" packages) | any cookie whose base64 body is block-aligned | the most common case; most langs' default "encrypted cookie" config is encryption-only, integrity tacked on later or never |
| **Encrypted URL/email-reset tokens** | password-reset, invite, or unsubscribe tokens with block-aligned bodies | oracle → plaintext recovery → token forgery; the highest-impact instance |
| **CBC-mode encrypted URLs/params in payment or SSO flows** | relay endpoints that decrypt a `?data=` blob before validation | check for padding distinct from logic errors before anything else |

For each candidate, apply the confirmation procedure: identify the block size, find the three-state distinction, then hand the confirmed oracle to PadBuster-class tooling. **Once an oracle is confirmed, stop**: full recovery is one automated run; don't re-confirm on other values of the same flow (same sink, same key).

### Hash identification + offline-cracking pointers

When a password/credential **hash** (not ciphertext) is in hand — from a database dump (`web-injection-sqli` extraction), a config file, or a breach record — identify it before choosing a cracking mode. Identify by structure first (`$<id>$` prefix and salt/hash split, or bare hex length):

| Structure | Likely family | hashcat -m |
|---|---|---|
| 32 hex chars | MD5 (bare) | 0 |
| 40 hex | SHA-1 (bare) | 100 |
| `$apr1$...` | Apache MD5-crypt | 1600 |
| `$1$...` | MD5-crypt (glibc) | 500 |
| `$2y$`/`$2b$`/`$2a$` | bcrypt | 3200 |
| `$5$...` / `$6$...` | SHA-256/512-crypt (Linux shadow) | 7400 / 1800 |
| `sha1:10000:<b64salt>:<b64hash>` | Django SHA-1 | (hash format; john has a dedicated format) |
| `sha512crypt` with rounds= | modern Linux shadow | 1800 |
| NT-hash (32 hex, from Windows dumps) | NTLM | 1000 |

Cracking is the last step, not the first: read the app's source and config for the hashing call (a misidentified mode wastes the whole run, and a recovered key or plaintext source beats a guess), then request the operator's `crack` gate with `gate_request(kind="crack", target=<the hash file, as it stands in the command>, tried=<what you read and checked first, and what it showed>, next_step=<the exact command and why>)` and follow its reply (`rules/core.md` §2). Once approved, the attack ladder, keyspace budget and mode table are in `skill_ref('password-auditing-methodology', 'attack-budgets')` and `skill_ref('password-auditing-methodology', 'hash-identification')`; GPU-heavy runs are `job_start` jobs with output to a file, bounded per `rules/core.md` §4. Host-derived hashes (Linux `/etc/shadow`, Windows SAM, service hashes) are covered from `skill_ref('linux-host-methodology', 'linux-cred-stores')` and `skill_ref('windows-host-methodology', 'windows-cred-stores')`.

## Weak Cryptographic Primitives (WSTG-CRYP-04)

Objective: application-level crypto (data at rest, signed tokens, password hashing) needs review even with solid TLS; mostly gray-box/source review.

**Baseline checklist**:
- IV random/unpredictable per encryption, never reused, never from a weak PRNG (`java.util.Random` unacceptable; `java.security.SecureRandom` fine).
- Asymmetric: prefer ECC with a secure curve (Curve25519); RSA ≥2048-bit, PSS for signatures, OAEP for encryption.
- Forbidden/weak: MD5, RC4, DES, Blowfish, SHA-1, 1024-bit RSA/DSA, 160-bit ECDSA, 2-key (80/112-bit) 3DES.
- Minimums: DH ≥2048 bits, integrity HMAC-SHA2, message hash SHA-256, RSA ≥2048, AES ≥128, ECDH/ECDSA ≥256.
- **ECB mode never**: identical plaintext blocks produce identical ciphertext blocks.
- CBC should be avoided in SSH contexts.
- Password hashing: prefer **Argon2id**, not a raw hash or reversible encryption.
  OWASP Password Storage guidance
  gives a baseline of **19 MiB memory (`m=19456` KiB), 2 iterations (`t=2`), parallelism
  `p=1`**, with documented equivalent memory/time tradeoffs. If unavailable, use scrypt
  (baseline `N=2^17`, `r=8`, `p=1`). Bcrypt is a **legacy** option (cost ≥10; account
  for its 72-byte password limit). Where FIPS requirements apply, use a validated
  PBKDF2-HMAC-SHA256 implementation with ≥600,000 iterations. Require a unique random
  salt and check parameters, not just the algorithm name; do not flag properly configured
  Argon2id as weak. PBKDF2-HMAC-SHA1 is legacy only (current OWASP baseline 1.4M iterations);
  the NIST SP 800-132 1,000-iteration floor is not a current security bar, and
  `PBKDF2WithHmacMD5` is not an acceptable alternative.

**Source review grep targets**:
```bash
grep -rniE "MD4|MD5|RC4|RC2|DES|Blowfish|SHA-1|ECB" .
```
```java
// Weak cipher instantiation
Cipher c = Cipher.getInstance("DES/CBC/PKCS5Padding");
// Weak hash
MessageDigest md5 = MessageDigest.getInstance("MD5");
Signature sig = Signature.getInstance("SHA1withRSA");
```
```java
// IV reuse check — a fresh IV must be generated per encryption, not reused globally
byte[] newIv = ...;
s = new GCMParameterSpec(s.getTLen(), newIv);
```
```java
// PBKDF2 usage — confirm iterations meet OWASP guidance (600k+ for HMAC-SHA256) and salt is random
PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, bytes * 8);
```
Grep for hardcoded secrets in the same pass:
```
User-related: name, root, su, sudo, admin, superuser, login, username, uid
Key-related:  public key, secret key, private key, passwd, share key, base64
Other:        sysadmin, privilege, master, token, Oauth, privatekey, shared secret
```
CWE cross-reference: CWE-261 (weak password crypto), CWE-323 (nonce/key reuse), CWE-326 (inadequate strength), CWE-327 (broken/risky algorithm), CWE-328 (reversible one-way hash), CWE-329 (non-random CBC IV), CWE-330 (insufficient randomness), CWE-347 (improper signature verification), CWE-780 (RSA without OAEP).

## Encrypted tokens (JWE) and key management, black box

Signed-token (JWS) tests are in `skill_ref('web-session', 'tokens-hsts')`. This section covers tokens whose *payload is encrypted* and the keys behind any token or cookie. Baseline guidance: RFC 8725, JWT Best Current Practices and RFC 7516 (JWE). All tests use tokens issued to your own tester account.

1. **Recognize the format.** A JWE compact token has **five** dot-separated base64url segments (protected header, encrypted key, IV, ciphertext, tag). Decode the header: `alg` is the key-management algorithm (`RSA-OAEP`, `RSA1_5`, `dir`, `A128KW`, `ECDH-ES`), `enc` the content cipher (`A128GCM`, `A128CBC-HS256`), optional `zip` (`DEF`), `kid`, and for ECDH `epk`. Other opaque blobs (framework encrypted cookies, `Fernet` tokens, Rails/Laravel encrypted values) use the triage in the sections above.
2. **Encryption is not authentication.** If the server publishes an encryption key (`"use":"enc"` in its JWKS) or accepts RSA public-key-encrypted tokens, anyone can *produce* a valid JWE for it. Encrypt a payload with your own claims to that public key (`jwt_tool`, Burp JWT Editor, `python-jose`/`jwcrypto`) and submit it: acceptance means the server treats successful decryption as proof of origin instead of requiring an inner signed JWT (nested JWT) or a symmetric AEAD key only the issuer holds. Control: a payload with a deliberately wrong tag is rejected.
3. **Key-management downgrade.** Change `alg` to a weaker value outside the documented set (`RSA-OAEP` → `RSA1_5`) or `enc` to a CBC-HMAC variant, re-encrypting with your own tester token; acceptance shows the server has no algorithm allowlist. `RSA1_5` (PKCS#1 v1.5) is a Bleichenbacher-class risk when the server's error or timing differs between "padding invalid" and "authentication failed": compare responses to a tampered encrypted key and a tampered ciphertext (indistinguishable is the secure result); do not run the adaptive attack, report the distinguishable oracle with the two samples.
4. **ECDH-ES `epk` validation.** Send your own token whose `epk` public point is not on the curve; the server must reject it. Library error text or a different timing pattern that depends on the point is invalid-curve evidence; stop after the single probe pair.
5. **Compression bound.** For `zip: DEF`, a few-KB token that inflates to a large body checks whether the server limits decompressed size; use a ratio of at most 1:100 on a small payload, never a bomb.
6. **Key hygiene visible from outside.**
   - Fetch the JWKS (`/.well-known/jwks.json`, discovery `jwks_uri`): private members (`d`, `p`, `q`, `dp`, `dq`, `qi`, or `k` for symmetric `oct` keys) must never appear; RSA modulus `n` bit length at least 2048; EC curves P-256 or stronger.
   - Rotation: when `kid` values change over time, tokens signed with a retired key (obtain one before the rotation, or from your own earlier session) must stop validating; a JWKS that keeps old keys valid forever fails rotation.
   - Environment separation: a token or cookie from staging, a second tenant, or another service accepted by production means shared keys (`aud`/`iss` tests in `web-session`).
   - One key for two jobs: the same secret/key signing tokens and encrypting cookies, or equal to a framework default (`APP_KEY`, `SECRET_KEY`, Rails `secret_key_base` from a sample config): `skill_ref('web-config', 'framework-debug-php-java')`.
   - Symmetric secret length: an `HS256` token signed with a short or dictionary secret is a cracking target (`crack` gate; `skill_ref('web-session', 'tokens-hsts')`).

Done when each issued token/cookie type has its format, algorithm set and key source recorded and items 2-6 have a result; a well-formed AEAD or nested-signed token with a controlled key set is recorded as a control working (stop rule: `skill_load('web-crypto')`). CWE for reports: CWE-347 (improper signature verification), CWE-327, CWE-321 (hard-coded cryptographic key), CWE-320/CWE-322 key-management issues as applicable.
