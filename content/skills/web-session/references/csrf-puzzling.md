# CSRF & Session Puzzling

## Cross-Site Request Forgery (WSTG-SESS-05)

Determine whether state-changing requests can be triggered from a third-party page using only the victim's ambient browser credentials (cookies / HTTP auth).

CSRF requires: (1) the browser auto-attaches session proof (cookies, HTTP Basic auth) regardless of origin, (2) the attacker can predict a valid request/URL/params, (3) the app trusts *only* that ambient credential. Form-based login is not the vulnerable credential; the automatically sent cookie is.

**GET-based exploit** (auto-fires via an invisible image, no click needed):
```html
<img src="https://target.example/fwmgt/delete?rule=*" width="0" height="0">
```

**POST-based exploit** (auto-submits on page load):
```html
<body onload='document.CSRF.submit()'>
<form action='https://target.example/Authenticate.jsp' method='POST' name='CSRF'>
  <input type='hidden' name='name' value='Hacked'>
  <input type='hidden' name='password' value='Hacked'>
</form>
```

**JSON-body CSRF** — when the app expects `application/json` and relies on that for protection, `enctype="text/plain"` fakes it:
```html
<form action='https://victimsite.com' method='POST' enctype='text/plain'>
  <input type='hidden' name='{"name":"hacked","password":"hacked","padding":"' value='something"}' />
</form>
```
The server parses the body as JSON if it doesn't check `Content-Type` strictly; the `padding` field absorbs the syntactic noise.

POST alone is no mitigation: both examples fire on page open. A CSRF-safe app needs an explicit per-request, unpredictable, session-bound token validated server-side (`SameSite=Lax/Strict` as defense-in-depth only).

### Variations, in order

Replay the state-changing request of your own second account (the victim), one change at a time, on a harmless field you restore; the control is the unchanged request succeeding. What passes then goes into a page on another site.

Token checks:
1. Delete the token parameter (and token header) altogether.
2. Send it empty, then as a random value of the same length.
3. Send the same parameters as a GET query: the check may cover only `POST`.
4. Use an unused token from your other account: the server may accept any token it issued.
5. A token tied to a cookie other than the session (`csrfKey`): changing the session cookie logs you out, changing the key cookie only refuses the token. Send your other account's key and token with the victim's session. The attack plants your pair in the victim.
6. A token that equals a cookie (double submit): send the same made-up value in both.

5 and 6 need a way to set a cookie in the victim's browser: a parameter reflected into `Set-Cookie` with CR/LF (`skill_ref('web-injection-http', 'crlf-splitting')`), script or a `Domain` cookie on a sibling (`skill_ref('web-session', 'cookies-fixation')`). Plant it, then submit:
```html
<form action="https://target.example/account/email" method="POST">
  <input type="hidden" name="email" value="MARK@example.com"><input type="hidden" name="csrf" value="fake">
</form>
<img src="https://target.example/?search=x%0d%0aSet-Cookie:%20csrf=fake%3b%20SameSite=None%3b%20Secure" onerror="document.forms[0].submit()">
```
Where the browser partitions third-party cookies (Firefox), the image's cookie does not reach the form's request: on a click, `window.open` the planting URL instead, then submit.

`Referer` and `Origin` checks:

7. Send no `Referer`, with `<meta name="referrer" content="no-referrer">` on your page: the check may apply only when the header is there. The same page posts `Origin: null`.
8. Keep the target's name where a substring check looks: a host such as `target.example.YOUR-HOST`, or `history.pushState('', '', '/?target.example')` before submitting, with `Referrer-Policy: unsafe-url` on your page.

Will the browser send the cookie? Read `SameSite` on its `Set-Cookie`:

9. `None` or no attribute (test Safari apart):
   - `None`: a top-level form. An image, a frame or a `fetch` with `credentials:'include'` carries it only where the browser lets third-party cookies through (Firefox does not by default).
   - No attribute: Firefox sends it on a top-level cross-site `POST`; Chromium treats it as `Lax`, yet sends it on such a `POST` for 2 minutes after it was set, so a flow that reissues it with a new value (a fresh SSO login) reopens that window.
10. `Lax`: a top-level GET navigation carries it, in the same window or a new one. Use an endpoint that takes GET, or a method override if the app honours it on a GET (Rack and Symfony read `_method` on `POST` only; test it): `document.location='https://target.example/account/email?email=MARK@example.com&_method=POST'`.
11. `Strict`: a page of the site that navigates by script or meta refresh to a path you choose (`/confirm?postId=1/../../account/email?email=MARK@example.com`, separators URL-encoded) makes the second request same-site. It needs the action to take GET. A 3xx redirect does not help in Chromium or Firefox: the chain you started stays cross-site.
12. A sibling subdomain is same-site, unless the parent is a public suffix: script there (XSS, a deployment you control) sends every `SameSite` cookie, WebSocket handshakes included; `fetch` needs `credentials:'include'`. From an `http:` sibling Chromium withholds `Lax` and `Strict` from the HTTPS site. Look for siblings in `Access-Control-Allow-Origin`, script sources and recon.

All refused: script on the origin or a CSPT (`skill_ref('web-client-side', 'resource-path')`) sends the request from the site itself. Where only a token, `Referer` or `Origin` check refuses, a framed click does too (`skill_ref('web-client-side', 'framing-leaks')`); a frame on your site gets no `Lax` or `Strict` cookie. For `Lax`, put the click in a window you open (`skill_ref('web-client-side', 'framing-advanced')`); `Strict` stays behind there too.

## Session Puzzling / Variable Overloading (WSTG-SESS-08)

Find a session variable set by one flow but trusted by a more-privileged flow (one variable name/slot reused for two purposes).

Classic pattern: a public entry point (e.g. password recovery asking for username/email) populates a session variable from user input; a supposedly authenticated page later reads *that same* variable without confirming a real login. Walk: recovery form → session gets `username` → hit the "private data" page trusting `session.username` → authentication bypassed.

Black-box: map every session variable touched by every entry point, then visit pages out of order to see whether leftover state from an earlier flow grants access to a later privileged flow. Gray-box source review is far more reliable. Remediation: one session variable, one purpose.
