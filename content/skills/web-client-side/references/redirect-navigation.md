# Open Redirect & Reverse Tabnabbing

## Client-Side URL Redirect / Open Redirect (WSTG-CLNT-04)

Objective: unsanitized input reaches `window.location` (or equivalent), letting an attacker redirect victims to an external, phishing-capable destination while the initial URL still shows the trusted domain.
```js
var redir = location.hash.substring(1);
if (redir) { window.location='https://'+decodeURIComponent(redir); }
```
```
https://www.victim.site/?#www.malicious.site
```
If the scheme prefix (`https://`) isn't hardcoded, this escalates
to JS execution:
```js
window.location = decodeURIComponent(redir);   // no forced https:// prefix
```
```
https://www.victim.site/?#javascript:alert(document.cookie)
```
Also bypasses access-control checks that gate on the *current* URL rather than the destination: chain to land a victim on a privileged internal function via a trusted-looking link.

## Server-Side Redirects (3xx `Location`) and Validator Bypass

A server-side redirector is any endpoint that returns a 3xx whose `Location` derives from input: login/logout `next`, password-reset and verification links, SSO/OAuth callbacks, payment returns, invite/unsubscribe links, locale switches, `/out` or `/r` redirectors, and proxy `Host`-derived absolute redirects. Inventory parameter names first — `redirect`, `url`, `next`, `nextUrl`, `return_to`, `returnUrl`, `continue`, `goto`, `dest`, `target`, `callback`, `out`, `back`, `to`, `r`, `u` — plus `redirect_uri`, `post_logout_redirect_uri`, `RelayState` for OAuth/OIDC/SAML.

The server's validator and the browser's URL parser disagree on malformed URLs; a value only has to be an external destination to the browser while passing the exact check the server performs. Probe the families one at a time against a harmless host you control (or the engagement's approved external callback), and keep a control that is rejected:

| Family | Examples | What the check often mistakes it for |
|---|---|---|
| Userinfo | `https://trusted.example@attacker.example`, `trusted.example%40attacker.example`, `a%40attacker.example%40trusted.example` | host is the part before `@` to a naive parser; browser goes to the part after |
| Backslash and slashes | `https://trusted.example\attacker.example`, `https://trusted.example\@attacker.example`, `///attacker.example`, `/\attacker.example` | browser treats `\` as `/`; validator sees a path |
| Whitespace/control in the scheme | `http%09://attacker.example`, `http%0a://attacker.example`, `trusted.example%09attacker.example` | leading/trailing whitespace or embedded tab/newline stripped by the browser |
| Fragment/query tricks | `trusted.example#@attacker.example`, `trusted.example?//@attacker.example`, `?next=//attacker.example#@trusted.example` | validator reads the path/host before `#`/`?`; browser resolves the rest |
| Unicode / IDNA | Cyrillic homoglyph, fullwidth dot `。`, trailing dot, punycode `xn--` | validator's hostname comparison vs browser IDNA/punycode normalization |
| Encoding / scheme smuggling | `//attacker.example`, `%2f%2fattacker.example`, `%252f%252fattacker.example`, `hTtPs://attacker.example`, `http:attacker.example`, `javascript:`/`data:`/`file:`/`gopher:` when the scheme is not pinned | partial decoding, case-insensitive scheme, or allowed non-HTTP scheme |

**Allowlist mistakes** to test before anything exotic: a substring or regex `contains` check (`trusted.example` passes `trusted.example.attacker.example`), a wildcard `*.trusted.example` that matches `attacker.trusted.example.attacker.net`, a missing scheme pin (`javascript:`, `data:`, `gopher:` accepted where a URL should be), and a validator and the browser disagreeing on case or IDN forms. If the endpoint also takes a path base (`/out?url=/…`), the browser resolves `//attacker.example` against the trusted origin. A robust validator canonicalizes with one WHATWG-compatible parser, compares exact scheme, IDNA-normalized hostname and an explicit allowlist (optional exact path prefix), and rejects protocol-relative and unknown schemes; the bypass family that works names the defect in the check.

**Cross-layer and chain cases**: `Host`/`X-Forwarded-Host`/`X-Forwarded-Proto` can change absolute redirect construction (`skill_ref('web-injection-http', 'host-header')`); CRLF in the redirect parameter passes a same-domain check on the visible value and then adds headers or a body of your own; a second `Location` does not move a browser (`skill_ref('web-injection-http', 'crlf-splitting')`); a server-side link unfurler or previewer that follows 3xx can chain an allowlisted open redirect to internal targets (`skill_ref('web-injection-ssrf', 'redirect-revalidation')`) — prove with a harmless target-host URL or your own listener, never internal addresses outside scope. A multi-hop chain where only the first hop is validated is part of the proof.

**OAuth/OIDC and production impact**: a redirector on the trusted origin inside the `redirect_uri` allowlist turns code delivery into code interception; `post_logout_redirect_uri` is often validated more loosely than `redirect_uri` and is worth checking separately (`skill_ref('web-authz', 'oauth')`, `skill_ref('web-authz', 'oidc')`). To claim impact beyond a redirect, show the chain concretely: the authorization `code`/token reaching your callback (one redacted value), or a victim's browser landing on your page after a trusted link. An open redirect alone with no code/credential chain is recorded with its observed effect only; do not claim account takeover without the chain.

**Validation:** give the exact request and the `Location` (or browser navigation result), the validator behavior (what was rejected in the control), and the canonical form that bypassed it. Record multi-hop only if the first and second hops were both observed; do not label a `Location` that never navigated as an open redirect in a browser if the response was never followed by a client.


## Reverse Tabnabbing (WSTG-CLNT-14)

Objective: a link opened with `target="_blank"` (or `window.open()`) without `rel="noopener noreferrer"` gives the new page a live `window.opener` that can silently navigate the *original* tab to a phishing page.

⚠️ Fixed by default in modern browsers (Chrome 88+; `noopener` implied for `target="_blank"`): relevant only for older browser requirements or IE.
```html
<!-- attacker-controlled page opened via the vulnerable link -->
<script>window.opener.location = "https://phishing-lookalike.example.org";</script>
```
**Test:** grep source for `target="_blank"` links missing `rel="noopener noreferrer"`, especially anywhere users can *insert their own links* (profile URLs, comments). Confirm exploitability by clicking the link and checking whether the original tab redirects.


