# WebSockets, postMessage & Browser Storage

## WebSockets (WSTG-CLNT-10)

Objective: WebSockets don't natively enforce origin checking, authentication, or authorization — the application has to implement all three itself.

Identify usage: grep client source for `ws://`/`wss://`, or watch the Network tab / ZAP's WebSocket tab. **Origin validation (CSWSH — Cross-Site WebSocket Hijacking)**: connect directly with a standalone WebSocket client tool — if the connection succeeds without the server checking the handshake's `Origin` header, any external site can open a WebSocket session using the victim's ambient credentials (cookies) — CSRF, but for a persistent bidirectional channel. **Confidentiality**: confirm `wss://` (TLS) is used, not plain `ws://` — apply the full `web-crypto` TLS checklist to the underlying connection. **Auth/authz**: WebSockets have no built-in equivalent — apply the standard `web-auth`/`web-authz` test suites to whatever mechanism the app layered on top. **Input sanitization**: replay and fuzz captured WebSocket frames (ZAP's WebSocket tab supports this directly) using the same payload classes as `web-injection-sqli`/`web-injection-other`/`web-xss` — a WebSocket channel is just another untrusted input path.


### Messages and the handshake

- **The client encodes before it sends** (`<` leaves as `&lt;` in the frame): intercept the frame in the proxy and send the raw value, `<img src=x onerror=print()>`. A message another person reads (a support chat) is stored XSS: `skill_ref('web-xss', 'stored')` for its gate.
- **A filter closes the socket or bans your address:** reconnect with `X-Forwarded-For: 192.0.2.1` on the handshake, then vary the payload (``<img src=x oNeRrOr=alert`1`>``). A ban lifted by a header you chose is a finding of its own.
- **Cross-site handshake without the cookie** (`SameSite=Lax`/`Strict`, or a browser that withholds third-party cookies): run the script from a sibling subdomain (`skill_ref('web-session', 'csrf-puzzling')` § Variations, in order).

## Web Messaging / postMessage (WSTG-CLNT-11)

Objective: confirm both the **sender** specifies a real target origin
(not `*`) and the **receiver** validates the sender's origin before
trusting message content.

```js
// Sending
iframe1.contentWindow.postMessage("Hello world", "https://www.example.com");
// Receiving — MUST check event.origin
window.addEventListener("message", handler, true);
function handler(event) {
    if (event.origin === 'https://chat.example.com') { /* exact full-origin match (scheme+host+port); a bare hostname never matches; avoid endsWith/indexOf/unanchored regex */ }
}
```
**No origin check at all** — accepts messages from any domain:
```js
function callback(e) { /* process message (e.data) — no check */ }
```
**Substring/suffix-match origin bypass** — intended to allow subdomains
but actually matches attacker-registered lookalikes:
```js
if (e.origin.indexOf(".owasp.org") != -1) { /* process */ }
// "www.owasp.org.attacker.com" contains ".owasp.org" too — passes the check
```
**Origin-checked but still XSS-vulnerable** — validating the sender doesn't make the *content* safe if it's then written unsafely:
```js
if (e.origin === "trusted.domain.com") { element.innerHTML = e.data; }  // still DOM XSS
```
Use `element.innerText` instead of `innerHTML` for message content unless HTML rendering is required (then sanitize with a library). Origin = scheme + hostname + port: `https://example.com` and `http://example.com`, or the same host on different ports, are different origins.

### A message that reaches a sink

**Assumption:** only the site's own frames send messages.
**Signal:** a `message` listener with no sufficient origin check whose data reaches `innerHTML`, `location.href`, a `src` or `eval`.
**Test:** read the handler for what it takes (a string, or `JSON.parse`) and which field picks the branch, then send that from your page:
```html
<iframe src="https://target.example/" onload="this.contentWindow.postMessage('<img src=x onerror=print()>','*')"></iframe>
```
- A string bound for `location.href` behind `indexOf('http:')` or `includes('https:')`: put what the check looks for in a comment, `javascript:print()//http:` or `javascript:print()//https:`.
- JSON whose branch sets a frame's or link's URL: `{"type":"load-channel","url":"javascript:print()"}`, with the type and field names the handler reads.

**Proof:** the marker runs in the target's origin.
**Not it:** a whole-origin comparison ahead of the sink. Framing refused is no defence: `window.open` the page and post to that window, unless its `Cross-Origin-Opener-Policy: same-origin` cuts the reference.

### A target origin checked as text and parsed as a URL

**Assumption:** a pattern over the `targetOrigin` string decides which host receives the message. The browser parses the string as a URL.
**Signal:** code that passes a query parameter, message field or `document.referrer` to `postMessage` as the target after a regex or `endsWith` check.
**Where:** common in embeddable widgets.
**Test** (your own listener page on an address you control, framing or opening the sender): supply `http://<your-IP-as-integer>/.target.com` as the origin and trigger the message. In `http://2130706433/.target.com` a check such as `https?://[^.]+[.]target[.]com` sees a subdomain, while the parser sees host `127.0.0.1` and path `/.target.com`. Short, hex and octal IP forms rewrite likewise. The integer matters only where the pattern forbids dots: a bare `endsWith(".target.com")` also passes `https://your.host/.target.com`.
**Proof:** your page receives it; with `https://x.target.com` it receives nothing.
**Not it:** a `*` target (the plain finding above); a check that compares `new URL(value).origin` against whole origins.
**Siblings:** any raw-string allow-list whose value is later parsed as a URL (redirect, `fetch`).

## Service Workers, Cache API and Web Workers

Given a same-origin script-write primitive (XSS, an upload served as JS, or a writable cache), a service worker becomes the persistence step that widens it. Start with the worker's registration boundary, how updates are applied, how it takes control of pages, and its fetch handler. List Cache API entries and their stored bodies, checking whether HTML or JS can be read straight out of a writable cache and whether limited script access could plant content that a normal page or another worker later loads. For a fetch path, a subresource requested from the page directly may differ from the same one flowing through `fetch(event.request)`: destination and mode change what a cross-origin control blocks and what the worker can observe. Do not call this persistence until scope, control, and update survival are demonstrated.

When script runs only inside a Web Worker, list what it can do instead of dismissing it: same-origin `fetch` carrying credentials, able to read and mutate state; `postMessage` bridges to the main page; IndexedDB/Cache shared with the origin; Blob/object URLs; import/WebSocket APIs. Establish what you can reliably reproduce first. When a user gesture is needed to escalate, give the exact gesture, its timing, the browser and whether it was visible — do not describe the result as zero-click XSS.


## Browser Storage (WSTG-CLNT-12)

Objective: identify what is stored client-side and whether anything sensitive sits there unnecessarily; all of it is readable by injected JS if an XSS exists on the origin.

```javascript
// localStorage — persistent across sessions
for (let i = 0; i < localStorage.length; i++) {
  console.log(`${localStorage.key(i)}: ${localStorage.getItem(localStorage.key(i))}`);
}
// sessionStorage — cleared on tab close
for (let i = 0; i < sessionStorage.length; i++) {
  console.log(`${sessionStorage.key(i)}: ${sessionStorage.getItem(sessionStorage.key(i))}`);
}
// IndexedDB — dump everything
indexedDB.databases().then(dbs => dbs.forEach(db => {
  const req = indexedDB.open(db.name, 1);
  req.onsuccess = () => {
    const idb = req.result;
    Array.from(idb.objectStoreNames).forEach(store => {
      idb.transaction(store, 'readonly').objectStore(store).getAll()
        .onsuccess = e => console.log(store, e.target.result);
    });
  };
}));
// Cookies
console.log(document.cookie);
```
Specific things to flag: auth tokens (especially JWTs) in `localStorage` — directly XSS-exfiltrable, unlike an `HttpOnly` cookie; tokens/session IDs that survive an explicit logout (check storage immediately after logging out); sensitive business data cached client-side with no clear functional need; `CryptoKey` objects stored in IndexedDB with `extractable: true` when they should be `extractable: false` (exposes raw key material to any script that can read the DB). Chain any finding here with `web-xss` — storage exposure is usually reported as part of an XSS *impact* assessment, not a standalone finding.


