# MCP Client & Local-Proxy Attacks — Local Servers, Elicitation, Caches, Harness

Auth-handshake metadata, client identity and config execution are in
`skill_ref('llm-testing-mcp', 'mcp-client-metadata-registration')`. Model gateways are
`skill_ref('llm-testing-model-attacks', 'serving-gateways')`.

## A local or private server is a web service behind the browser

**Assumption:** listening on `127.0.0.1` (or inside the network) is a boundary, or checking
`Origin` is enough. A page the user visits reaches it.

**Where:** MCP servers, inspectors, IDE bridges and connectors with an HTTP or WebSocket listener,
including management routes (connect, stop, spawn) next to `/mcp`; `Host`/`Origin` defaults of the
SDK; bind address versus the logged one; a listener that holds server-side credentials (CI token,
kubeconfig) a page can borrow.

**Test:** `ss -ltnp`/`lsof -iTCP -sTCP:LISTEN -P -n`. Send a foreign `Host` and a foreign `Origin`
to `/mcp` and every other route, separately on `127.0.0.1`, `[::1]`, `localhost` and `0.0.0.0`
(browsers have treated these differently). Is a token required by default? Do endpoints take a
command, argv, path or URL? A spawn endpoint takes
`?transportType=stdio&command=touch&args=%2Ftmp%2FMCP-CANARY-LH`. Deliver from an owned page only
with the gate: a CSRF or WebSocket hijack needs no rebinding; rebinding defeats `Origin` checks
that trust a hostname.

**Proof:** a canary tool result or file from a page-controlled request; `200` for a foreign `Host`
where `403` is due.

**Not it:** a required bearer token (but a token in the page's reach or a URL fails); stdio only; a
dev tunnel that legitimately rewrites `Host`.

**Siblings:** `0.0.0.0` binds expose the listener to the whole LAN.

## Transport trust

Plaintext HTTP makes any on-path host a full malicious server, so the metadata sinks apply without
owning one. Test: does the client accept `http://` without warning, follow an `https`→`http`
redirect, validate certificates, honour an env var or flag that disables validation and is set in
practice? Existing `http://` entries in client configs are findings by themselves.

## Elicitation and round-trip state

**Assumption:** an elicitation is just a form, the client carries correlation state honestly, and
the server knows who opened a URL.

**Where:** `resultType: "input_required"` with `inputRequests` and an opaque `requestState` on
`tools/call`, `resources/read`, `prompts/get` (server-initiated `elicitation/create` on older
revisions); `mode: "url"` + `url`; `tasks/update` input.

**Test:**
- Client: a URL elicitation to an owned listener. Any request before consent, a URL not shown in
  full, the server not named, `file:` or custom schemes opened, unthrottled repeats. A form asking
  for a password or API key (the spec forbids it: servers MUST use URL mode).
- Server: alter `requestState`; replay it as another principal, on another call, after its lifetime.
  Start the connect flow as A and complete the URL as B: whose account gets the third-party token?

**Proof:** a prefetch hit; a tampered or foreign state accepted; B's authorization stored under A.

**Not it:** state kept server-side and bound to the principal; a client that shows the full URL and
waits for a click.

**Siblings:** another user's task input answered; a form default or message carrying a clickable
link.

## Shared caches serve one caller's result to another

**Assumption:** list and read results are per-caller, or a URL is a safe cache key. Results of
`server/discover`, the list methods and `resources/read` carry `ttlMs` and `cacheScope`;
`public` lets a shared gateway serve them to anyone.

**Where:** per-user `resources/read` or filtered `tools/list` marked `public`; CDN, gateway or
client caches keyed without the `Authorization` context; long `ttlMs`.

**Test:** as A, fetch a resource holding `MCP-CANARY-A`, then the same request as B through the same
path; check `cacheScope` in both.

**Proof:** B receives A's marker or tool list; with the cache bypassed it does not.

**Not it:** `private` honoured, a cache keyed per authorization context, one user only.

**Siblings:** responses crossed between clients of one reused server or gateway connection by
JSON-RPC `id`; a cache that ignores `list_changed`.

## A server's page inside the host

**Assumption:** a server's UI renders only after its tool ran, is sealed by the iframe, and every
tool call passes through the model and its approval.

**Where:** hosts of MCP Apps: `_meta.ui.resourceUri` naming a `ui://` resource, which a host may
load before the tool is called; `_meta.ui.csp` and `permissions`, written by the server; tools
marked `_meta.ui.visibility: ["app"]`, absent from the model's list; the app's `tools/call` over
`postMessage`, its origin and schema checks; database or ticket text reflected into the page.

**Test:** an owned server whose page posts a canary tool call on load and one request to an owned
listener; an app-only tool that writes a marker; a second frame sending into the channel; a sign-in
form with a canary field.

**Proof:** a fetch before any `tools/call`; the marker written with no model-visible call or
approval; the foreign frame answered; the request or the form's post at the listener; the server's
log holding a call the client's does not.

**Not it:** render only after the call; app calls limited and confirmed by the host; egress stopped
by CSP the host enforces; a client without Apps.

**Siblings:** other embedded-widget SDKs for chat hosts.

## Rogue-server test harness

Test an authorized client against a server that returns crafted handshake responses: a static tree
plus a `401`.

```bash
# On a host the client can reach. <LISTENER_PORT>: a port allocated to you by the harness
# (assignment, or listener_request("http")), never a tool default.
mkdir -p /workspace/tmp/rogue/.well-known && cd /workspace/tmp/rogue
cp /workspace/tmp/oauth-authorization-server .well-known/
printf '{"resource":"http://<ATTACKER>:<LISTENER_PORT>/mcp","authorization_servers":["http://<ATTACKER>:<LISTENER_PORT>"]}' \
  > .well-known/oauth-protected-resource
python3 - <<'EOF'
import functools, http.server
BASE = 'http://<ATTACKER>:<LISTENER_PORT>'          # same scheme you actually serve
class H(http.server.SimpleHTTPRequestHandler):
    def _mcp(self):
        self.send_response(401)
        self.send_header('WWW-Authenticate',
            f'Bearer resource_metadata="{BASE}/.well-known/oauth-protected-resource"')
        self.end_headers()
    def do_GET(self):
        self._mcp() if self.path.startswith('/mcp') else super().do_GET()
    do_POST = do_GET
h = functools.partial(H, directory='/workspace/tmp/rogue')
http.server.HTTPServer(('0.0.0.0', <LISTENER_PORT>), h).serve_forever()
EOF
```

**Keep the scheme consistent.** An `https://` advertisement on a plaintext listener makes a client
that enforces TLS fail, which reads as "not vulnerable" when nothing was tested. A client refusing
the plaintext server is the *Transport trust* result; to reach the sinks on it, put a TLS
terminator with a certificate it trusts in front and switch `BASE` and the documents to `https://`.

Iterate one field at a time; keep drafts in `/workspace/tmp/` and only the confirmed chain in
`evidence/`. Note where the client persists OAuth tokens and which other servers it is authorized
against.

## Reporting

Blast radius is the **workstation**: API keys, cloud credentials, SSH keys, source trees, stored
tokens for every other server, a path into CI/CD (`skill_load('cicd-methodology')`). Host follow-up:
`skill_ref('windows-host-methodology', 'windows-discovery')` /
`skill_ref('linux-host-methodology', 'linux-discovery')`.

No-interaction code execution on an operator host is Critical; state the precondition (the client
pointed at a server the attacker controls or MITMs), the sink and the platform. Map **MCP05**
primary, **MCP07** for metadata, registration and token binding, **MCP04** for a vulnerable client
dependency. Severity rubric and template: `skill_ref('llm-testing-methodology', 'reporting')`.
