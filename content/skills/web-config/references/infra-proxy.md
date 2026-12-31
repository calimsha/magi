# Infrastructure & Reverse-Proxy Configuration

## Network & Platform Infrastructure Configuration (WSTG-CONF-01, 02)

Objective: confirm every element of the stack (web server, app server, backend DB, auth backend, reverse proxies) is patched, hardened, and not on default settings.

Gray-box review (given version/patch info) beats black-box guessing: tools give false positives (backported patches that don't bump the version) and false negatives (obscured `Server` headers, undisclosed vendor vulns).

**Admin/management tooling** for the platform is distinct from the app's admin interface (WSTG-CONF-04): identify what manages the server (file-based config, GUI tooling, FTP/WebDAV/NFS/CIFS for content deployment), confirm default creds were changed and access is restricted, especially where a third party manages content remotely.

**Baseline configuration review** — check against a known-good baseline:
- Disable unused server modules/ISAPI extensions (smaller attack surface).
- Custom error pages for 4xx/5xx — verify app errors never leak stack traces/code in production.
- Server process runs with minimized OS privileges.
- Logging captures both access and errors (see logging checklist below).
- Server is tuned against overload/DoS.
- On IIS: never grant non-admin identities read/write to
  `applicationHost.config`/`redirection.config`/`administration.config`,
  never share them on the network.
- Sensitive config values encrypted at rest, not stored in plaintext-readable config files.

Baseline tools: CIS-CAT Lite, Microsoft Attack Surface Analyzer, NIST
National Checklist Program.

**Logging review checklist**: security-relevant events are logged with enough context to investigate; logs hold no secrets/unneeded sensitive data; data is sanitized before storage/display; access is restricted; logs are tamper-protected and retained; logging failures don't leak debug info; logs can be centralized/correlated across a distributed deployment.

## Reverse Proxy Misconfigurations

Objective: a reverse proxy/load balancer/CDN in front of the backend is attack surface: misconfigurations expose backend-only functionality, leak internal routing, or open request-smuggling/desync bugs.

**HTTP header handling** — proxy and backend often disagree on which headers are hop-by-hop vs. end-to-end and on duplicated or oddly cased/whitespaced headers (the gap `web-injection-http`'s Request Smuggling and Host Header Injection exploit). Review proxy config for which headers it strips/rewrites/trusts blindly (`X-Forwarded-*`, `X-Real-IP`) versus what the backend reads.

**Nginx-specific issues**:
- **`alias` directive traversal misconfig** — a `location` block using
  `alias` without a trailing slash on the matched location can allow
  path traversal past the intended directory boundary:
  ```nginx
  location /files {
      alias /var/www/uploads/;
  }
  ```
  Requesting `/files../` (no trailing slash) can resolve outside `/var/www/uploads/` depending on Nginx version and block syntax; check `alias` blocks specifically (`root` lacks this failure mode).
- **`merge_slashes off`** — Nginx normalizes repeated slashes (`//`→`/`) by default; where this is explicitly disabled (often to support a specific app requirement), path-based access-control `location` blocks that assume normalized paths can be bypassed with a doubled slash the block's regex doesn't anticipate.
- **Unescaped URI matched against a regex `location` block** — a regex-based `location` matched against the raw, un-normalized request URI (before Nginx's own internal normalization runs) can let an encoded traversal sequence reach a block it was meant to be excluded from.
- **A raw backslash passed on** (`proxy_pass` without a path, Apache `nocanon`) to an application server that serves its own static files: `skill_ref('web-authz', 'path-traversal')` § A static file route that takes a backslash for a separator.

**Caddy matcher-bypass patterns**: Caddy's path matchers operate on the decoded path by default; an encoded traversal sequence can reach a route a matcher meant to exclude if the matcher and the file-serving logic disagree on decode timing.

## Apache: modules that read one path two ways

**Assumption:** every module reads the request's path alike. `mod_rewrite` treats its result as a URL and cuts it at
`?`, `mod_proxy` treats the file name as a URL, `<Files>` compares a name on disk, and PHP-FPM picks the script by its
own reading.

**Signal:** Apache with PHP-FPM behind `SetHandler`, one script guarded by `<Files>`/`<FilesMatch>`, `RewriteRule`s that
build a file path or set a handler. Black-box: a lone `401`/`403` on a `.php` file, an upload folder under rewrites.

**Test** (reads only, the plain path as control):
- `GET /admin.php%3Fooo.php`: `<Files "admin.php">` sees another name, PHP-FPM still runs `admin.php`.
- `GET /upload/<yours>.gif%3Fooo.php` where a rule matching `\.php$` sets the handler (`[H=…]`).
- `GET /user/<you>%2F<your-file>%3F` where the rule appends a suffix after your value.

**Proof:** the plain path is denied or served inert, and the `%3F` form returns the protected page, runs the script or
returns the file without the suffix. PHP-FPM reached directly, on port 9000 or its socket, is another matter:
`skill_ref('linux-host-methodology', 'linux-discovery')` § PHP-FPM on loopback.

**Not it:** a front proxy that rejects the encoded `?` or turns it into a query; both forms treated alike; a `404`
because the file behind the rewrite is absent.

## Apache: a rewrite or a backend header chooses the file or the handler

**Assumption:** a rewrite target stays under the DocumentRoot, and `Content-Type` only describes a response. A target
that is wholly taken from the URL is tried under the DocumentRoot and as a filesystem path; on a CGI local redirect the
`Content-Type` the script sent selects the handler.

**Signal:** rules shaped `RewriteRule "^/html/(.*)$" "/$1.html"`; a CGI that copies input into `Location`; virtual hosts
with separate roots.

**Test:**
- Root: `GET /html/usr/share/<known-package-file>%3F` (`%3F` drops the `.html`; Debian and Ubuntu allow `/usr/share`
  by default, other directories need their own `<Directory>` grant).
- Handler, where a CGI reflects a redirect parameter:
  `?r=http://%0d%0aLocation:/ooo%0d%0aContent-Type:server-status%0d%0a%0d%0a` (`/ooo` is any local path).

**Proof:** a file from outside the site, or the `server-status` page that its own URL refuses.

**Not it:** `..` or slash normalisation tricks; a rewrite with a fixed directory in front of the captured value; both
forms answered alike.

**Siblings:** `mod_proxy` handler or unix-socket SSRF; a local-only application installed outside the root; a WAF module
rewriting the response type after the application set it.

## Edge debug headers and response overrides

**Assumption:** the edge's diagnostic switches answer only its operator, and a client cannot change the headers an object
is served with.

**Signal:** Akamai, Envoy or another CDN in the response headers; assets served from S3-style storage; an edge failover
or error page that takes a URL.

**Test** (one request each, with a fresh cache-buster shown to be part of the key, so no visitor receives your variant):
```bash
curl -sD- -o /dev/null -H 'Pragma: akamai-x-get-extracted-values, akamai-x-get-cache-key' "https://<TARGET>/?cb=<random>"
curl -sD- -o /dev/null -H 'X-Envoy-Force-Trace: 1' "https://<TARGET>/?cb=<random>"
curl -sD- -o /dev/null "https://<TARGET>/<static-object>?response-content-type=text/plain&cb=<random>"
```
Also try `response-content-disposition` and `response-cache-control`, and point a URL-taking edge page (`?page=`,
`?url=`, the `@<canary>` form included) at your own listener.

**Proof:** `X-Akamai-Session-Info` naming variables, origin hosts or secrets; an unsigned override applied to the
response; an internal header obeyed from outside; a fetch at your listener. A leaked token is recorded, and replayed
only under `cred-use`.

**Not it:** ordinary cache headers; the header stripped on the way; an override inside a URL the application signed
itself.

**Siblings:** a cache that leaves the override out of its key (`skill_ref('web-injection-http', 'cache-poisoning')`);
an edge script that moves a valid CSP nonce onto injected markup; edge-function debug traces, which open to a signed
`Akamai-Ew-Trace` token found leaked.

## Load-balancer rule order and second doors

**Assumption:** the rule that matches a request is the restrictive one, and every request arrives through the CDN or WAF
and the listener the rules were written on. Rules run by priority and the first match wins.

**Signal:** an AWS load balancer doing the sign-in (OIDC, Cognito) or a source-IP allow-list, often behind CloudFront.

**Where:** a broad `/*` forward ranked above `/admin*` with authentication; one target group behind a second balancer,
listener or port; a balancer open to `0.0.0.0/0`; `routing.http.xff_header_processing.mode = preserve` with an
application that trusts the address.

**Test** (read the rules where access is provided; from outside, plain `GET`s):
1. The protected path by the public name, then at the balancer's own DNS name (`curl --connect-to` keeps Host and SNI).
2. The same on each other listener or port that DNS and certificates show.
3. `X-Forwarded-For: 127.0.0.1` on a page the address list guards.

A balancer name outside scope is a `scope`/`new-host` question first.

**Proof:** the protected data without the sign-in, or an outside address let through.

**Not it:** a security group limited to the CDN's prefix list; the broad rule forwarding to a different target group.

**Siblings:** origin exposure (`skill_ref('external-methodology', 'origin-and-cdn')`), gateway stage URLs, `location`
order in any proxy.
