
# Code Audit Crypto & Token Validation — Symmetric Crypto, RSA, Hashing, Randomness, TLS Verification

Scope/ROE and severity caveats: see `code-audit-methodology`.

Sections 6-7 of the verifier-side review that starts in `references/crypto-token-validation.md`
(the producer/consumer inventory of section 1, calibration and local proof in section 8). A proof uses
**throwaway keys you generate**, where the spine puts it (a local instance:
`references/dynamic-verification.md`).

## Scope

- Symmetric crypto, RSA, password hashing, randomness, constant-time comparison
- TLS certificate verification turned off

## 6. Symmetric crypto, RSA, hashing, randomness

| Shape | Grep | Finding when |
|---|---|---|
| ECB | `ECB`, `MODE_ECB`, `CipherMode.ECB`, `aes-128-ecb`, `AES/ECB` | it encrypts anything structured |
| CBC without authentication | `CBC`, `AES/CBC/PKCS5Padding`, `MODE_CBC` | no MAC (or MAC-then-encrypt) and a decrypt error is distinguishable → padding oracle (`web-crypto`, `skill_ref('web-crypto', 'primitives')`) |
| Static or derived IV | `iv = key[:16]`, `new byte[16]` as IV, `IV.fromLength`, `Buffer.alloc(16)` | the IV does not come from a CSPRNG per message |
| GCM/CTR/ChaCha nonce | `nonce`, `GCMParameterSpec`, `AesGcm` | nonce from a counter reset at restart, a timestamp, a request id, or random 96-bit under one key past the NIST SP 800-38D bound of 2^32 invocations; reuse under one key breaks confidentiality and the authentication key |
| RSA | `RSA/ECB/PKCS1Padding`, `RSA_PKCS1_PADDING`, `padding.PKCS1v15` for encryption | encryption uses PKCS#1 v1.5 where decryption errors are observable; OAEP is the repair; keys < 2048 bits |
| Key material | `SecretKeySpec(`, `Buffer.from('...')`, `bytes.fromhex(` literals | a literal, a single SHA-256 of a password, or the same key for encryption and signing |
| Hash as integrity/signature | `md5`, `sha1`, `MD5CryptoServiceProvider` | the digest authorizes something an attacker influences |

Password storage (OWASP Password Storage Cheat Sheet):
Argon2id at least m=19 MiB, t=2, p=1; scrypt N=2^17, r=8, p=1; bcrypt cost >= 10 and its 72-byte input
limit handled; PBKDF2-HMAC-SHA256 >= 600,000 iterations where FIPS applies. Read the configured work
factor in the code (`PASSWORD_HASHERS` order in Django: the first entry hashes new passwords), a per-user
salt, and a rehash-on-login path. A reversible or unsalted store is a finding at once; a low work factor is
a hardening note unless the database is in the threat model of the brief.

Randomness for any value an attacker must not guess (session id, reset token, invite, API key, nonce):

| Stack | Not a CSPRNG | Use |
|---|---|---|
| Python | `random` | `secrets` |
| Node | `Math.random`, `uuid` v1 | `crypto.randomBytes`, `crypto.randomUUID` |
| Java | `java.util.Random`, `Math.random`, `ThreadLocalRandom` | `SecureRandom` |
| PHP | `rand`, `mt_rand`, `uniqid`, `lcg_value` | `random_bytes` |
| Ruby | `rand`, `Random.new` | `SecureRandom` |
| Go | `math/rand` | `crypto/rand` |
| .NET | `System.Random` | `RandomNumberGenerator` |
| C | `rand`, `random` | `getrandom`, `/dev/urandom` |

A time-seeded generator, a time-ordered id (UUID v1/v7) or a sequential counter is guessable from a few
outputs. Impact is decided by the **consumer**: what does presenting the value grant?

## 7. TLS certificate verification disabled

| Stack | Grep |
|---|---|
| Python | `verify=False`, `ssl._create_unverified_context`, `CERT_NONE`, `check_hostname = False` |
| Node | `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED`, `checkServerIdentity: () =>` |
| Java | trust-all `X509TrustManager`, `HostnameVerifier` returning `true`, `ALLOW_ALL_HOSTNAME_VERIFIER`, `NoopHostnameVerifier` |
| .NET | `ServerCertificateValidationCallback = (...) => true`, `DangerousAcceptAnyServerCertificateValidator` |
| Go | `InsecureSkipVerify: true` |
| PHP | `CURLOPT_SSL_VERIFYPEER, false`, `CURLOPT_SSL_VERIFYHOST, 0`, `'verify_peer' => false` |
| Ruby | `OpenSSL::SSL::VERIFY_NONE`, `verify_ssl: false` |
| Dart / Swift | `badCertificateCallback = (...) => true`; `URLCredential(trust:)` in an unconditional challenge handler (`skill_ref('code-audit-languages', 'mobile-native-source')`) |

Decide by the shipped default, not the grep hit: a flag behind `if DEBUG` or a test helper is not a finding
until the production configuration reaches it. Impact is what the connection carries: credentials,
webhook payloads, and above all **update or plugin downloads** (a code-delivery channel). Local proof:
a throwaway TLS server with a self-signed certificate
(`openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -subj /CN=localhost -days 1`;
`openssl s_server -accept 8443 -cert c.pem -key k.pem -www`), the application configured as shipped
connecting to it; acceptance is the finding, rejection under verification-on is the negative control.

## Next steps

- Calibration, caller-side evidence, impact, safe proof and completion for these sections → `references/crypto-token-validation.md`, section 8; the section-1 table there needs a verdict per row
- A secret or key found in the tree, and the live-routing question → `references/framework-secrets.md`
- Dart/Swift certificate callbacks and other mobile sources → `skill_ref('code-audit-languages', 'mobile-native-source')`
- Exploiting a confirmed flaw → `web-session`, `web-authz`, `web-crypto`
