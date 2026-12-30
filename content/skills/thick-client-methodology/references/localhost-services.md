# Localhost Services & Browser-to-Desktop Bridges — HTTP/WebSocket APIs, DNS Rebinding, Native Messaging

Operator-provisioned tools used here: check `command -v ss`, `command -v lsof`, `command -v curl`, `command -v tshark`,
`command -v websocat`. If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other branches may continue without claiming the missing coverage.

Scope/ROE: finding and probing a listener on the pod copy is free. On a target host, launching the app, binding to
its port and sending requests are `state-change`-class for any request that acts (reads are read-only). A DNS-rebinding
proof needs an attacker-controlled name; use only a domain/resolver the operator provisioned for the engagement or
a pod-local lab resolver — registering external domains or serving rebinding pages from the internet is an external
asset needing operator sign-off. Without one, the Host/Origin acceptance test in Step 3 is the evidence, stated as
"rebinding-feasible, not demonstrated".

Desktop apps open loopback HTTP/WebSocket/JSON-RPC servers for their browser extension, web UI, updater, device
bridge or helper. **A web page the user visits can reach them**: a browser sends cross-origin requests to
`127.0.0.1` on the page's behalf, and a malicious page can also try DNS rebinding. The finding is a loopback
service whose actions are reachable by that page without a credential the page cannot hold.

## Step 1 — find every listener the app opens

```bash
# Linux: listeners with the owning process (run as the app's user, app running)
ss -ltnup | grep -E '127\.0\.0\.1|\[::1\]|0\.0\.0\.0|\*'
lsof -nP -iTCP -sTCP:LISTEN        # also macOS
# Windows
Get-NetTCPConnection -State Listen | Select LocalAddress,LocalPort,OwningProcess
netstat -ano | findstr LISTENING
```

Diff the listener table before launching the app and after. Record per listener: bind address, port (fixed or
random/ephemeral — a random port written to a file or the registry is still discoverable by every local user and by
page-side port scanning), owning process and its integrity/user. `0.0.0.0`/`::` binds are a LAN finding on their own
(`web-config` territory for the exposed API). Also grep the decompiled code and config for fixed ports, `HttpListener`,
`net/http`, `Kestrel`, `express`, `ws://127.0.0.1`, `localhost:`.

## Step 2 — identify the interface

`curl -si http://127.0.0.1:PORT/` and common paths (`/api`, `/status`, `/version`, `/health`, `/ws`, `/rpc`,
`/.well-known/`) on the pod copy. Classify: REST/JSON, JSON-RPC, WebSocket, gRPC-web, custom TCP. A captured request
from the vendor's own browser extension/web UI (browser devtools Network tab, or `tshark -i lo -f 'tcp port PORT'`)
gives the real grammar: reuse it instead of guessing.

## Step 3 — the browser-reachability matrix (run each row once, record the answer)

A real browser adds an `Origin` header (and for DNS-rebound requests a `Host` header holding the attacker's name).
Replay those headers with `curl` from the pod:

| Test | Request | Control working | Finding |
|---|---|---|---|
| **Origin on HTTP** | `curl -si http://127.0.0.1:PORT/api/x -H 'Origin: https://attacker.test'` | 403 / rejected Origin | the data/action is returned to any origin; check `Access-Control-Allow-Origin` (`*` or reflected origin turns it into a cross-origin read) |
| **Host header (DNS rebinding feasibility)** | `curl -si http://127.0.0.1:PORT/api/x -H 'Host: attacker.test:PORT'` | 4xx / dropped | served normally → rebinding-feasible (the service never checked what name it was addressed by) |
| **WebSocket Origin** | `curl -si -N http://127.0.0.1:PORT/ws -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' -H 'Origin: https://attacker.test'` | 403 | `101 Switching Protocols` → cross-site WebSocket hijack: the browser does not apply the same-origin policy to WebSocket handshakes, so the Origin check is the only gate |
| **Simple-request CSRF** | `POST` with `Content-Type: text/plain` (or form-encoded) and the JSON body in the payload | 415 / content-type enforced | state-changing action accepted with a CORS-safelisted content type: no preflight stands in the way |
| **Credential** | same call with no token, then a wrong token | 401/403 | action works without a secret; or the secret is a fixed/predictable value, sits in the URL/logs, or is served by an unauthenticated `/token` endpoint that the browser can read |
| **Method/verb** | `OPTIONS` preflight then the real verb; `GET` for an action | preflight rejects, GET refused | actions via `GET`/img-tag reachable |

The first three are the high-yield rows: no Origin/Host validation on an unauthenticated action surface is the
classic. A listener that requires a bearer token the page cannot obtain, validates `Host` against an allow-list and
checks `Origin` on WebSockets is the control working; record it as such.

**Reachability limits that depend on the browser version** — state the browser you tested, not a general claim:
Chromium's Local Network Access gate (Chrome 142 and later asks the user for permission before a public website may
reach loopback or private addresses)
changes what a drive-by page can do in that browser; other browsers and non-browser clients (an Office macro, a
sandboxed app, another local process) are not covered by it. A user-granted permission still lets the request through.
Do not conclude "not exploitable" from the browser prompt alone.

## Step 4 — DNS rebinding, when the Host row said feasible

1. Pre-requisite: the Host-header row above returned the data. If the service validates `Host` against an allow-list
   (`localhost`, `127.0.0.1`, its own name), rebinding is dead — record the control and stop.
2. Lab design: an authoritative resolver you control answers `rebind.lab.test` with a routable address first, then
   (short TTL) with `127.0.0.1`; the page served from that name then fetches `http://rebind.lab.test:PORT/` same-origin
   once the resolver flips. The NCC Group "Singularity of Origin" framework (github.com/nccgroup/singularity) packages
   the DNS server, the web server and the attack payload manager; run it only on the pod, a lab network, or the operator-provisioned domain.
3. Success criterion: the page-side script receives a response that required the loopback service's own data or
   action (read the canary value, trigger the canary action), with the victim browser being your own test browser.
4. Negative control: the same page with the Host-validating build/config, or with a token the page cannot read —
   refused. Without it, "rebinding works" cannot be told from "any local request works".

## Browser-to-desktop bridges that are not HTTP

- **Native messaging**: a browser extension talks to a desktop host through stdin/stdout. The host manifest
  (`allowed_origins` list of extension IDs) is registered per user — Windows `HKCU\Software\Google\Chrome\NativeMessagingHosts\<name>`,
  macOS `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/`, Linux `~/.config/google-chrome/NativeMessagingHosts/`
  (Firefox uses `allowed_extensions`). Checks: wildcard or over-broad
  origins, a host that executes whatever string the extension sends, a manifest in a user-writable location that a lower-trust local process can repoint to its own binary.
- **Custom URL schemes / deep links** (`myapp://`): arguments the OS passes to the registered handler. Test the same
  argument-injection and path-reflection classes as `references/electron.md` (shell.openExternal and protocol handlers); on Windows a
  handler registered with `"%1"` unquoted splits on spaces.
- **Local helper installers** (certificate, driver, update helpers) that a web page triggers through a loopback call:
  the page → helper → privileged action chain is this reference's chain with a stronger payoff; treat the helper as an IPC server
  (`references/ipc-local-services.md`).
- **Debug ports left on**: `--remote-debugging-port`, `--inspect`, JDWP (`-agentlib:jdwp`), .NET `DOTNET_` diagnostics sockets.
  A DevTools/CDP endpoint on loopback gives full control of the renderer; the Host-header and Origin rows apply to it as well.
- **Loopback OAuth redirect listeners** (the native-app flow of RFC 8252, `http://127.0.0.1:<port>/callback`): the
  listener should bind loopback only, check `state`, accept one callback and close, and the authorization request
  should carry PKCE so that a local process that reads the code off the callback cannot redeem it. Test: bind order
  (does the app tolerate another local process holding the port first), a callback with a wrong `state`, a replayed
  code. The client-side check passing while the token endpoint skips PKCE verification is a server finding (`skill_ref('web-authz', 'oauth')`).

## Evidence and cleanup

Per finding in `/workspace/evidence/`: the listener row (port, owner, bind address), the exact request/response pairs
for the matrix rows (headers included), the canary read/action, and the browser name and version if a browser was
involved. Remove the canary state (setting, file) the test changed. Tokens discovered are evidence files with
`record_cred` (`rules/core.md` §8).

## Next steps

- Listener serves an API whose own auth/authorisation is the question → `web-api` / `web-methodology` on the captured endpoint inventory.
- The service is OS IPC (pipe, COM, XPC, D-Bus) rather than loopback TCP → `references/ipc-local-services.md`.
- Electron's own CDP/remote debugging switches and `webContents` handlers → `references/electron.md`.
- Loopback listener that terminates TLS with an app-bundled private key or certificate → `references/secrets-memory.md` (embedded key) and `references/traffic.md` (interception).
