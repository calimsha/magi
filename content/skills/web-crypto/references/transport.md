# Transport-Layer Crypto — Weak TLS & Cleartext Channels

## Weak Transport Layer Security (WSTG-CRYP-01)

Objective: confirm TLS is not just present but correctly configured — protocol version, cipher suite, certificate, and implementation all matter independently.

**Protocol/cipher weaknesses to scan for**: SSLv2 (DROWN), SSLv3 (POODLE), TLSv1.0 (BEAST), TLSv1.1 (deprecated, RFC 8996), EXPORT ciphers (FREAK), NULL ciphers (no encryption), anonymous ciphers, RC4 (NOMORE), CBC-mode ciphers (BEAST, Lucky 13), TLS compression (CRIME), weak DHE keys (LOGJAM). Prefer TLS 1.3 over 1.2 for post-quantum cipher compatibility. Most of these need an active on-path position and significant resources: calibrate severity, don't default every legacy-protocol finding to critical.

```bash
# Automated
/opt/tools/testssl.sh/testssl.sh <TARGET>
sslscan <TARGET>
sslyze <TARGET>
nmap --script ssl-enum-ciphers -p 443 <TARGET>

# Manual protocol/cipher probing
openssl s_client -connect <TARGET>:443 -ssl3        # should fail/refuse on a hardened target
openssl s_client -connect <TARGET>:443 -cipher RC4   # should fail/refuse
gnutls-cli <TARGET>:443
```
⚠️ Modern OpenSSL/GnuTLS often can't attempt legacy protocols/ciphers at all, so a refused connection can be a false negative. Confirm your tool supports the weak option before trusting a clean result.

**Certificate review** — strength: ≥128-bit security; classical signatures RSA-3072+ or ECDSA P-256+ with SHA-256+; key exchange ECDHE P-256/X25519 minimum; post-quantum readiness increasingly expected (ML-DSA-44+ per FIPS-204, ML-KEM-512+ per FIPS-203, hybrids like X25519+ML-KEM-768 acceptable in transition). Validity: within its validity period (certs issued after Sep 2020 capped at 398 days, tightening toward 47 days by March 2029), signed by a trusted CA (an internal CA is fine for internal-only apps; don't flag it just because your machine lacks it), SAN matching the hostname (browsers ignore CN; a raw-IP request mismatches any cert). Issuer/SAN fields can leak internal hostnames: also a recon source (`web-recon`).

**Known implementation CVEs** worth version-checking regardless of protocol/cipher config: Debian OpenSSL predictable PRNG (CVE-2008-0166), OpenSSL insecure renegotiation (CVE-2009-3555), Heartbleed (CVE-2014-0160), F5 TLS POODLE (CVE-2014-8730), Schannel DoS (MS14-066/CVE-2014-6321). A TLS library or product whose exact version is fingerprinted → the `cve` helper (`cve-research`), given by the handler with that version and its evidence; other roles hand the fingerprint back.

**Application-level TLS misuse** (distinct from server config):
- **Mixed active content** — scripts/CSS loaded over HTTP into an HTTPS page are modifiable in transit (code execution in the page); modern browsers block it, but confirm on the target. Mixed *passive* content (images) is lower severity.
- **HTTP→HTTPS redirect gap** — an on-path attacker can intercept the initial plain-HTTP request before the 301 (`sslstrip`). Full defense needs HSTS preload (hstspreload.org); header-level check in `web-config`'s HSTS test.

## Sensitive Info Sent via Unencrypted Channels (WSTG-CRYP-03)

Objective: confirm credentials, session identifiers, and regulated PII never transit in plaintext, even momentarily in a mostly-HTTPS flow.

```bash
# Basic Auth over plain HTTP — credentials are base64-ENCODED, not encrypted
curl -kis http://<TARGET>/restricted/
```
```html
<!-- Form action pointing at http:// instead of https:// -->
<form action="http://example.com/login"> ... </form>
```
**Session cookie leak pattern**: login completes over HTTPS and issues a cookie *without* the `Secure` flag, but some other page on the same domain is reachable over plain HTTP — the browser will attach that cookie to the insecure request, leaking the session ID in the clear (chain into `web-session`'s cookie-attribute test for the full `Secure`/`__Host-` checklist).

**Other flows to check for HTTP fallback**: password reset/change, any "re-authenticate with a third-party provider" flow (e.g. payment processing), and anything else that transmits credentials or a fresh secret.

**Source/log grep for accidentally-logged secrets**:
```bash
grep -rE "Pass|password|pwd|user|guest|admin|encry|key|decrypt|sharekey" ./PathToSearch/
grep -rE "[0-9]{6}" ./PathToSearch/   # adjust pattern per PII format (phone, SSN, etc.)
```
Regulated-data categories to check for plaintext transit: SSNs, bank account numbers, passport/driver's license/state ID, healthcare/insurance records, payment card numbers.
