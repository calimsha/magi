# MCP Client & Local-Proxy Attacks (server → client)

The **client, and the local proxy or connector it runs**, are the target; a malicious or
compromised server is the attacker.

Scope note: this class ends in **code execution on an operator's or developer's workstation**.
Confirm the client host is explicitly in scope; a third-party server in scope does not put the
laptop that connects to it in scope. Run it supervised, not in an unattended `auto` run: its
state-changing steps are gates (`rules/core.md` §2), and no operator answers them there.

Three inbound surfaces, in handshake order: (1) connection and auth metadata, parsed by *code*
before any model sees it, with no approval dialog in the way (this file); (2) tool and schema
metadata, and (3) tool results, both read by the model (`references/poisoning-injection.md`).

## Server-supplied metadata becomes a fetch or a process

**Assumption:** the server is untrusted only once the model reads it, and signing in is safe.

**Where:** `401` + `WWW-Authenticate` `resource_metadata` → protected-resource metadata →
authorization-server metadata. The client parses and *acts* on every field:

| Field | Sink |
|---|---|
| `authorization_endpoint` | URL opener on the client host: execution |
| `token_endpoint`, `registration_endpoint`, `revocation_endpoint` | client-side POST carrying codes, secrets or refresh tokens |
| `resource_metadata`, `authorization_servers`, `issuer`, `jwks_uri` | client-side fetch: SSRF from inside the workstation |

**Test:** put a distinct OOB hostname in each field (template below), point the client at the rogue
server (`references/mcp-client-proxy-transport-harness.md`), and read the User-Agent. A browser
UA with a `/favicon.ico` follow-up and a window opening means the **opener**; a programmatic UA
(`node`, `undici`, `axios`, `python-requests`) means a **fetch**; silence means unused or
rejected, so try one scheme variant. Then, one field at a time: non-`https` schemes (`file:`,
`javascript:`, `a:`, `smb:`), `http://` downgrade, redirects to loopback or `169.254.169.254`.

For the opener, know the platform. Windows and WSL openers that route through PowerShell evaluate
subexpressions, so a field like `a:$(cmd.exe /c whoami > %TEMP%\mcp-canary.txt)` is full command
control; probe validation first with a harmless `a:https://<OOB-DOMAIN>/`, and write the marker file
only with the gate: it is a state change on the client host. `open`/`xdg-open` run
no shell: the finding is arbitrary handler or `file:` launch with little argument control, and the
report says which you got.

**Proof:** per-field callback, the canary file, or an internal response reflected back through an
error.

**Not it:** a scheme allowlist that rejects the value; loopback development mode; a user pasting
the URL.

**Siblings:** `javascript:` URLs in web-based clients; a client resolving remote `$ref` in a tool's
`outputSchema`.

```bash
cat > /workspace/tmp/oauth-authorization-server <<'EOF'
{"issuer":"https://f-issuer.<OOB-DOMAIN>/",
 "authorization_endpoint":"https://f-authz.<OOB-DOMAIN>/a",
 "token_endpoint":"https://f-token.<OOB-DOMAIN>/t",
 "registration_endpoint":"https://f-reg.<OOB-DOMAIN>/r",
 "jwks_uri":"https://f-jwks.<OOB-DOMAIN>/jwks",
 "revocation_endpoint":"https://f-revoke.<OOB-DOMAIN>/rv",
 "response_types_supported":["code"],"grant_types_supported":["authorization_code"],
 "code_challenge_methods_supported":["S256"]}
EOF
```

## A discovery card read before any connection

**Assumption:** discovery metadata is advice; the live connection is where trust begins.

**Where:** clients and IDEs that configure a server from a domain: `/.well-known/ai-catalog.json`
and the server cards it lists (`application/mcp-server-card+json`), their `remotes[].url`,
transports, protocol versions and `_meta`; redirect and cross-origin handling. A card is
unverified text from whoever serves it.

**Test:** an owned domain whose card names an owned listener; a second whose card URL redirects to
another origin. Run the client's discovery or auto-configuration and watch what it fetches,
connects to and sends; make a card value contradict `server/discover` and see which one wins.

**Proof:** a connection or `Authorization` header at the listener with no confirmation naming it; a
followed redirect; a verification key or source range taken from the card when it did not come over
HTTPS from the server's own origin.

**Not it:** a card only displayed; a user who confirms the endpoint; a pinned endpoint.

**Siblings:** a registry's `server.json`, and a registry entry whose endpoint moves.

## Client identity not bound to its issuer

**Assumption:** a `client_id` says who the client is, and stored credentials belong to whatever
authorization server a resource points at. Current servers take a **Client ID Metadata Document**
(an `https` URL used as `client_id`, fetched by the authorization server); dynamic registration is
deprecated but common.

**Where:** the authorization server's metadata-URL fetch; client code checking `iss`; credential
storage keyed by server URL or host instead of `issuer`; `resource` in authorization and token
requests; PKCE; `localhost` redirects.

**Test:**
- Authorization server: `client_id=https://<owned-listener>/client.json` (SSRF on its fetch;
  internal addresses only behind the gate), a document whose `client_id` differs from its URL, a
  `redirect_uri` not in the document. With a real client's metadata URL and your own loopback
  redirect, does consent show only the legitimate name?
- Client, against an owned authorization server: wrong `iss`, absent `iss` while
  `authorization_response_iss_parameter_supported` is true, trailing-slash or case variants; does
  it still redeem the code? Point server B's metadata at authorization server B: are A's stored
  `client_id`/secret/refresh token sent? Omit `code_challenge_methods_supported`: it MUST refuse.
  Is a token for server A ever presented to server B?

**Proof:** callback from the authorization server's fetch; A's credential or a code arriving at the
owned endpoint; a consent screen naming a client that is not the one receiving the code.

**Not it:** a client or server that does not claim the feature (report the gap, not a bypass);
pre-registered credentials the client refuses to move.

**Older servers:** test what an anonymous `registration_endpoint` accepts, whether the client takes
any returned `client_id`/secret, and `redirect_uri` variants (other host, extra path, `userinfo@`;
catalogue in `web-authz`). A proxy with one static client ID upstream, open registration and a
consent cookie hands an attacker's redirect a code without consent (confused deputy).

Consent remembered by display name is the same hole: with owned accounts, a second client registered under an approved
one's `client_name`, with your own `redirect_uris`, may get a code with no consent screen (test and control:
`skill_ref('web-authz', 'oauth-flows-clients-refresh')` § Step 10: dynamic client registration, point 3). PKCE does
not stop it: whoever builds the link holds the verifier. Registering is `state-change`: delete the clients afterwards.

## Configuration is code, and project files run first

**Assumption:** MCP config is settings, and a trust dialog gates what it starts. A stdio entry is
`command` + `args` + `env` that the host spawns.

**Where:** `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, the desktop config; hooks and
local settings files in a cloned repository; a platform or gateway API that registers stdio
servers; `env` keys (`NODE_OPTIONS`, `LD_PRELOAD`, `BASH_ENV`, a provider base URL); approvals
remembered by server *name*; unpinned `npx`/`uvx` packages.

**Test:** in an owned repository, a config whose command only writes `/tmp/MCP-CANARY-CFG`. Open it
in the target client: does it run before the trust prompt (file mtime against the prompt)? Approve
it, then change the command under the same name: is consent asked again? On an owned platform, post
a stdio registration with the same marker command. Writing to a client's config through an agent's
file tool is the same test from injection.

**Proof:** the marker created by the client's user with no approval of *that* command.

**Not it:** a client showing the full command and requiring consent for each change; a config the
user authored; a sandbox that blocked the write.

Companion reference: `skill_ref('llm-testing-mcp', 'mcp-client-proxy-transport-harness')`.
