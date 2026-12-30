# Cookies, Fixation & Exposed Session Variables

## Cookie Attributes (WSTG-SESS-02)

Confirm every session-relevant cookie carries the attributes that constrain how/where it can be sent.

```bash
curl -s -D- https://<TARGET>/login | grep -i set-cookie
```
- **`Secure`** — HTTPS only; without it an attacker who forces any HTTP request to the domain (WSTG-SESS-09) gets the cookie in cleartext.
- **`HttpOnly`** — blocks `document.cookie`; doesn't stop XSS (attacker JS can still fire authenticated requests), and keeps the value from script only while no response reflects it (sandwich, below).
- **`Domain`** — looser than needed (e.g. `Domain=mydomain.com` when only `app.mydomain.com` needs it) lets any vulnerable subdomain harvest the cookie.
- **`Path`** — `/` when unrelated apps share the domain leaks the cookie to all of them.
- **`Expires`** — persistent cookies need a bounded lifetime; a session cookie should have none.
- **`SameSite`** — `Strict` (first-party only), `Lax` (browser default; sent on top-level cross-site navigation but not subresource requests, so `SameSite` alone is not a complete CSRF defense), `None` (sent everywhere; **requires** `Secure` or modern browsers drop the cookie).

**Cookie prefixes** — rules the browser applies to a name when the cookie is set; the server receives only names and values:
- `__Host-` — strictest: requires `Secure`, a secure-origin set, **no** `Domain`, `Path=/`. Best for session tokens: a sibling subdomain cannot store or overwrite this name. It can store a different name that the server's parser reads as this one (below), so the prefix is not a full defence.
- `__Secure-` — requires `Secure` + a secure-origin set.

Gold-standard config to check for: `Set-Cookie: __Host-SID=<token>;
path=/; Secure; HttpOnly; SameSite=Strict`.

## Session Fixation (WSTG-SESS-03)

Confirm the session token is **rotated** on authentication; if the pre-login token stays valid post-login, an attacker who plants a pre-chosen token gets account access when the victim logs in.

```bash
# 1. Unauthenticated request — note the issued session cookie
curl -s -D- https://<TARGET>/ | grep -i set-cookie
# 2. Authenticate while sending that same cookie back
curl -s -D- -b "JSESSIONID=<value from step 1>" -X POST https://<TARGET>/authentication.php -d 'user=x&pass=y'
# 3. If the response does NOT set a *new* session cookie, the original
#    value is now a valid post-auth token — fixation confirmed.
```
Full test with two accounts (attacker + victim), for sites without full HSTS: capture the cookie jar pre-login, have the victim log in, then swap in the pre-login cookies and try a privileged action — success means fixation is exploitable. Remediation: invalidate the existing session ID and issue a fresh one immediately upon successful authentication.

## Exposed Session Variables (WSTG-SESS-04)

Confirm the session token itself (not just page content) is protected in transit and never cached.

Checks: is the token *always* sent over HTTPS, with no path that degrades to HTTP (swap `https://` to `http://` mid-flow)? Is a **different** token issued for unauthenticated/public tracking (sharing one lets the public channel leak the authenticated token)? Are `Cache-Control` directives applied everywhere the token transits: `Cache-Control: Private` is insufficient (non-shared proxies and local disk caches can retain it); use `no-store` plus `Expires: 0`; HTTP/1.0-only caches ignore `no-cache`, so `Expires`/`max-age=0` must be present too.

**GET vs POST**: session tokens/credentials passed via GET land in proxy and server access logs and are trivially shareable via a crafted link — verify server-side code rejects the same parameters resubmitted as GET, not just that they arrived via POST in the happy path.

## One Cookie header, several readers

The browser stores cookies one way; a WAF, proxy and framework each split the `Cookie` header their own way. Learn the backend's parser first with raw headers on an endpoint that echoes or acts on a cookie, then show in a browser who could plant it. Use your own accounts and marker values, and expire what you planted.

### Quotes and legacy syntax

**Assumption:** every reader finds the same names and values.

**Signal:** a Java or Python backend, a WAF of another make in front, a cookie echoed or re-issued, a CSRF token held in a cookie.

**Where:** raw `Cookie` handling and framework parsers (Tomcat, Jetty, Undertow, Zope, Python `SimpleCookie`).

**Test:**
- `Cookie: probe="a; flag=b"`: does the app see a `flag` cookie? Compare with `probe=a%3B+flag%3Db`.
- A second name behind a weaker separator: `prose="x" injected=1` (Undertow), `prose=a,injected=1` (Zope), `prose=a injected=1` (Python's `SimpleCookie`).
- Prepend `$Version=1; `: Tomcat-based stacks switch to legacy rules, where a quoted value may hold `;` and `,` and a backslash is dropped, so `q="\m\a\r\k"` reaches the app as `mark`. Add `$Path=/x; $Domain=example.com` and look for them in `Set-Cookie`.
- Octal escapes in a quoted value: Python stacks (Flask, Django) decode `q="\155ark"` to `mark` and `\073` to `;`, with no `$Version`.

**Proof:** one header yields two cookie maps and it matters: a filtered marker reaches its sink, or a double-submit token you planted passes on your own account.

**Not it:** a proxy that rewrites the header; quoted values rejected; a value that reaches no sink or returns still escaped.

### Cookie sandwich: an HttpOnly value reflected

**Assumption:** `HttpOnly` keeps the session value away from script.

**Signal:** you have script or a cookie write on the site, and a response reflects some other cookie (visitor or tracking ID, error page, JSON).

**Where:** Tomcat and Jetty (legacy mode); Flask and servers built on Python's `SimpleCookie`, with no `$Version` needed. Django splits at `;` before it unquotes, so it does not join the cookies.

**Test** (your own session; `/json` is the reflecting endpoint):
```js
document.cookie = '$Version=1; path=/json';      // Tomcat/Jetty only
document.cookie = 'param1="start; path=/json';   // opens the quote
document.cookie = 'param2=end"; path=/';         // closes it
```
Longer paths are sent first, then older cookies, so the session cookie lands inside `param1="start; SID=<yours>; param2=end"`. Request the endpoint with credentials; Flask writes the semicolons as `\073`.

**Proof:** your HttpOnly value in something script can read (a body, or a cookie set without `HttpOnly`); without the opening quote only your own value returns.

**Not it:** only your own values echoed; a parser that splits at the semicolons; a page that dumps the raw header (a simpler leak of its own).

### A prefixed name the browser never saw

**Assumption:** a `__Host-` cookie that arrives was set by this host over HTTPS.

**Signal:** session or CSRF cookie relies on the prefix, and you control script on a sibling subdomain or a plain-HTTP origin.

**Where:** backends that trim Unicode whitespace from names (Django, where the last duplicate wins; ASP.NET) or accept legacy syntax (Tomcat, Jetty).

**Test** (from the sibling; neither name begins with `__Host-` to the browser, so `Domain` is allowed):
```js
document.cookie = `${String.fromCodePoint(0x2000)}__Host-name=MARK; Domain=example.com; Path=/`;
document.cookie = '$Version=1,__Host-name=MARK; Domain=example.com; Path=/x/';
```
Request the app and read which value it takes for `__Host-name`, with the real cookie present and absent. The second form needs a request under its path (`/x/`), longer than any other cookie's, because `$Version` must open the header.

**Proof:** the server reflects or acts on `MARK` as the prefixed cookie.

**Not it:** the browser refusing a literal `__Host-` write (the rule working); a server that keeps the genuine value; an application cookie with no prefix.

**Siblings:** other Unicode whitespace; in Safari, if U+2000 is refused in a name, try U+0085 and U+00A0.

### Cookie tossing: one request path under another session

**Assumption:** the session a request carries is the one this host issued to this browser.

**Signal:** a shared parent domain with a sibling you can script (XSS, user deployments, takeover); no `__Host-` on the session cookie; a state change or an OAuth account-link callback on its own path; no CSRF token.

**Test** (accounts A, attacker, and V, victim, both yours; in V's browser, on the sibling):
```js
document.cookie = 'session=<A-token>; Domain=example.com; Path=/api/profile; Secure';
```
The longer path is sent first, on that path only, so V stays logged in elsewhere. As V, change a display name or link a throwaway provider account; for OAuth, plant it on both the path that starts the flow and the callback, since `state` is tied to the session that began it. Repeat without the planted cookie.

**Proof:** V's action lands in A's account. `SameSite` does not stop it: the sibling is same-site.

**Not it:** bearer-header authentication; a server that takes the genuine value of two (read both the jar's order and the parser's choice).

**Siblings:** fixation with a planted pre-login identifier; overriding a double-submit CSRF cookie.
