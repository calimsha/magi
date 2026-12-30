# Authentication Bypass & Alternative Channels

## Bypassing Authentication Schema (WSTG-ATHN-03)

Objective: skip or trick the auth check entirely rather than guess credentials.

**Direct page access** — request the post-auth page/endpoint directly without logging in; many apps gate navigation but not the endpoint itself.

**Parameter tampering** — a fixed value the app trusts as proof of auth:
```
https://<TARGET>/page.asp?authenticated=no  →  try: ?authenticated=yes
```
Check URL params, POST body fields, and cookies — not just the URL.

**Session ID prediction** — sample several tokens in sequence; linear or partially changing IDs narrow the space for brute force. Full token-analysis method (structure, randomness, GUID/ObjectId/`mt_rand`): `skill_ref('web-session', 'lifecycle')`.

**SQL injection on the login form itself** — see `web-injection-sqli` for the full payload set; `' OR '1'='1' --` against a naively concatenated login query bypasses auth entirely.

**PHP loose-comparison bugs** (legacy codebases):
```php
// unserialize() on a user-controlled cookie, then loosely compared:
if ($sessiondata['autologinid'] == $auto_login_key) { $login = 1; }
```
Boolean `true` loosely equals any non-empty string: a serialized cookie with `autologinid` as `b:1` bypasses the comparison regardless of the real hash.

**PHP "magic hash" collision** — some hash outputs in the form
`0e<digits>` are interpreted as scientific notation (zero) when loosely
compared (`==`), so two *different* passwords whose MD5 hashes both happen
to start with `0e` and contain only digits will compare equal:
```php
md5('240610708') == md5('QLTHNDT')  // both hash to "0e..." forms → true
```
Identify the app's hash algorithm, then try a known magic-hash string against any account (`spaze/hashes` has precomputed collisions per algorithm). Success shows a loose-comparison bug *and* unsalted legacy hashing.

**Same-length-password acceptance** — log in with any password of the *correct length* but wrong content. Success indicates an encoding bug where invalid chars collapse to a wildcard (e.g. `?` in a SQL `LIKE`) and passwords stored in plaintext or reversibly encrypted.

## Client certificates (mTLS)

**Assumption:** TLS verified the certificate, so the name in it is the user. The application may read another
certificate, believe a proxy header, or look up certificate fields before validating them.

**Signal:** certificate login, a gateway asking for one, `ssl-client-cert` or `X-SSL-Client-*` in code or docs.

**Where:** code that loops over `X509Certificate[]` for a match instead of taking `[0]`; a proxy that terminates TLS and
forwards identity in headers (nginx `ssl_verify_client optional_no_ca` forwards a certificate nobody verified); SAN,
issuer, AIA or CRL URLs that reach an LDAP or SQL query or a fetch.

**Test** (your own certificate and account):
- Chain: `cat own.crt own.key other-cn.crt > chain.pem; curl --tls-max 1.2 --cert chain.pem …` (`other-cn.crt`
  self-signed, in your second account's name; it needs no valid key) and read which name the application uses.
- Header: send the proxy's identity header yourself, through the proxy and at the backend if it is reachable in scope.
- Lookups: a self-signed certificate whose AIA or CRL URL points at your listener.
- Also: your certificate on another account, an expired or revoked one, one from your own CA (the CA names in
  `openssl s_client` output are a hint to the client; acceptance is the proof).

**Proof:** a session as the second name; a request at your listener; data read as another identity.

**Not it:** the server takes `[0]`; the proxy strips inbound identity headers; certificates only identify a service.

**Siblings:** other proxy identity headers (`X-Forwarded-User`).

## Weaker Authentication in Alternative Channels (WSTG-ATHN-09)

Objective: the primary web login can be solid while a parallel channel (mobile-optimized site, partner site sharing accounts, call center, IVR, dev/staging environment) implements weaker checks for the *same accounts*.

Discovery: read the site's own content (FAQs, support docs, ToS,
`robots.txt`/`sitemap.xml`) for references to mobile/alternate domains;
grep prior proxy logs for `mobile`/`android`/`ipad`/`sso`/`auth` in
paths/bodies; search for other properties from the same org that share the
account base.

For each discovered channel, build a capability matrix and compare against
primary:
```
              Primary   Mobile   Call Center   Partner (SSO)
Register        Yes       -           -              -
Log in           Yes      Yes         Yes           Yes
Password reset   Yes      Yes         Yes             -
```
Call-center identity-verification questions are often the weakest link. Where testing the alternative channel is out of scope, still document its existence: it lowers the assurance of the primary channel.
