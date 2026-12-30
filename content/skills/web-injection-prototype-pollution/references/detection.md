# Prototype Pollution — Detection, Source Vectors & Filter Bypasses

## Client-side detection

Probe via URL fragment/query — no round-trip needed — then check in devtools:
```
https://example.com/#__proto__[testpolluted]=reflected
https://example.com/#constructor[prototype][testpolluted]=reflected
https://example.com/?__proto__[testpolluted]=reflected
```
```javascript
({}).testpolluted;   // "reflected" = polluted through this source; undefined = not
```
Burp's **DOM Invader** automates source + gadget discovery for the client-side variant.

## Server-side detection (no console — infer from externally visible behaviour)

Target an endpoint that merges/clones request JSON and use a **non-destructive** indicator. The classic
Express tell: polluting `json spaces` changes whether later JSON responses are pretty-printed:
```http
POST /api/update HTTP/1.1
Content-Type: application/json

{"name":"test","__proto__":{"json spaces":10}}
```
Other behavioural tells: a property the client never sent appearing in later responses; a
status/header/content-negotiation change after polluting a framework-internal property; a parsing or
error-message change for previously-accepted input. Time-based `{"__proto__":{"...":"..."}}` shifts
also work when a polluted property feeds a slow path.

**Status probe:** pollute `{"__proto__":{"status":555}}`, then send broken JSON: an error answer that now carries
`555` (status line or body) confirms. Pick an unusual code in 400–599. Try it where `json spaces` changes nothing:
Express from 4.18 on ignores that one.

A server-side pollution stays in the process for every user until restart: it needs a `state-change` gate, and set
the property back (`json spaces` or `status` to `0`) where a second pollution can.

## Parsing-source vectors — the source is any structured parse, not just `JSON.parse`

Pollution needs a sink that walks keys, but the **source** can be any parser that produces nested
objects from attacker input:
```
# query string / qs (Express) — bracket or dotted:
?__proto__[polluted]=1
?constructor[prototype][polluted]=1
a[__proto__][b]=c                     # urlencoded body, same shape
# JSON body:
{"__proto__":{"polluted":1}}
# YAML / TOML config parsers, multipart field names, and any custom "path-assign" (lodash.set-style)
obj.__proto__.polluted = 1
```

## Filter bypasses

- **`__proto__` key blocked** → use `constructor.prototype`, which reaches the same object:
  `{"constructor":{"prototype":{"polluted":1}}}`
- **One-pass (non-recursive) key stripping** → nest the forbidden key so a single removal *reconstructs*
  it: `__pro__proto__to__` collapses to `__proto__` after one strip.
- **Scope-limited sanitizer** — a filter applied to the JSON body but not to the **query parser**, or
  to `JSON.parse` but not to a `lodash.set`/path-assign sink, leaves the other source open. Test every
  source vector, not just the one the app documents.

## Gray-box

Grep for hand-written or library recursive merge/clone/extend/deep-assign/`set` functions; confirm whether `__proto__`/`constructor`/`prototype` keys are explicitly rejected before assignment, and check dependency versions against known prototype-pollution advisories (an outdated pinned merge/clone utility is frequently the root cause).
