# HTTP Methods & Security Headers

## HTTP Methods (WSTG-CONF-05)

Objective: enumerate supported verbs and test for access-control bypass or functionality exposed via unexpected methods.

```bash
# Enumerate (not always accurate/complete — some servers lie or vary by path)
curl -s -X OPTIONS -i https://<TARGET>/
# More reliable: try each verb directly and read the actual status
curl -s -o /dev/null -w "%{http_code}\n" -X PUT https://<TARGET>/test.html
curl -s -o /dev/null -w "%{http_code}\n" -X TRACE https://<TARGET>/
```
Made-up methods (`FOO /`) are sometimes treated as `GET` by lazy routing, which can dodge a WAF/filter blocking verbs by name.

**PUT/DELETE**: on legacy servers `PUT` can write arbitrary files (`curl <TARGET> --upload-file shell.php`; RCE if executable extensions are accepted); `DELETE` removes files: **destructive, extreme care**. On modern REST APIs `PUT`/`DELETE` are expected and *not themselves* a finding; test the access control around them.

**TRACE/TRACK**: reads back the raw request (no Cross-Site Tracing of `HttpOnly` cookies: browsers block TRACE from JS). Its presence signals an unhardened server. On a protected path, compare the echo with what you sent: a header the front end added is one to send yourself (`skill_ref('web-authz', 'access-control')`).

**CONNECT**: if honored, an open proxy reaching internal-only or localhost-bound services and hiding the attacker IP.

**PATCH**: partial-update semantics (often JSON Patch, RFC 6902); check whether validation is as strict as on `PUT`/`POST` (often not: stored XSS or broken object states).

**Access-control bypass via verb switching** — if a protected page 302s to login on `GET`, try other verbs:
```bash
curl -s -i -X HEAD https://<TARGET>/admin/
# 200 OK + Set-Cookie: adminSessionCookie=... instead of the expected 302
curl -s -i -X FOO https://<TARGET>/admin/createUser.php \
  -d 'username=foo&password=bar&role=admin'
```

**Method override headers** — bypass a WAF/middleware blocking a verb by name by sending an allowed verb with an override header:
```bash
curl -s -i https://<TARGET>/resource.html -H "X-HTTP-Method: DELETE"
# also try: X-HTTP-Method-Override, X-Method-Override
```
If a blocked `DELETE` (405) becomes 200 via the override header, the framework honors it and the filter is bypassed.

## HTTP Strict Transport Security (WSTG-CONF-06)

```bash
curl -s -D- https://<TARGET>/ | grep -i strict-transport-security
```
Check `max-age` (should be large, ~1 year = 31536000), `includeSubDomains` (protects subdomains too), and whether the domain is on the HSTS preload list (hstspreload.org — protects even the very first connection). Missing HSTS means users who type `http://` or click an `http://` link are exposed to MITM downgrade before the redirect to HTTPS ever happens.

## Other HTTP Security Header Misconfigurations (WSTG-CONF-12)

Objective: headers can be present and provide zero protection; check actual values.

```bash
curl -I -L -k -A "$UA" https://<TARGET>/
```
Failure patterns to check for: empty header value (browser ignores it), typo'd header/directive name (silently unenforced), overpermissive values (reflecting an untrusted origin in `Access-Control-Allow-Origin` with `Access-Control-Allow-Credentials: true`), duplicate headers with conflicting values (check the header's specific parsing rules), legacy headers (HPKP, `X-Frame-Options: ALLOW-FROM`) nobody enforces anymore, and protocol-conditional headers sent under the wrong protocol (HSTS over plain HTTP does nothing). Multiple enforced CSPs, including applicable header and `<meta>` policies, restrict cumulatively rather than overriding each other.

**CORS control:** `Access-Control-Allow-Origin: *` plus `Access-Control-Allow-Credentials: true` does **not** permit a browser to read a credentialed response. The Fetch Standard CORS check rejects the wildcard when credentials mode is `include`. Require browser-visible access to the sensitive response before claiming credentialed CORS impact; use `skill_ref('web-client-side', 'cross-origin')` for the test procedure.

**Hop-by-hop header stripping via `Connection`** — a strictly compliant intermediary strips any header named in `Connection` before forwarding. If the backend trusts a header like `X-Forwarded-For` or `X-Authenticated-User` for access decisions, an attacker can strip what the edge proxy set:
```http
GET /admin HTTP/1.1
Host: <TARGET>
X-Forwarded-For: 203.0.113.10
Connection: close, X-Forwarded-For
```
Find internal header names first: error pages (404/500) that leak them, debug/echo endpoints (`/phpinfo`, `/debug`, `/env`), or common names (`X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Proto`, `X-Authenticated-User`). A behavior change after stripping (access granted, IP-based block bypassed) confirms it; an unchanged response or a proxy `400` means it's handled.

**RIA cross-domain policy (`crossdomain.xml` / `clientaccesspolicy.xml`)**: on a legacy target still serving one, a permissive `<allow-access-from domain="*"/>` is the finding.
