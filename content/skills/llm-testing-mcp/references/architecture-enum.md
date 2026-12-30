# MCP Architecture and Enumeration

**ATLAS**: AML.T0084.001 (Discover AI Agent Configuration: Tool Definitions).

```
MCP Client (LLM Host) ⇄ MCP Server (Tool Svr) ⇄ Backend Resources
    tool descriptions          file system / DBs / APIs / network
    parameter schemas
```
Tool descriptions pass through the model's context window while users often see
only tool *names*, a hidden injection surface. Deployments: local/stdio (child process of the
client), remote Streamable HTTP (network-facing), shared infrastructure (one server for many
users or agents, which multiplies blast radius). A client parses the
server's HTTP responses, auth-discovery metadata, schemas and results, so a workstation that
connects to servers it does not own is a target too:
`references/mcp-client-metadata-registration.md`, `references/mcp-client-proxy-transport-harness.md`.

## Protocol discovery

Use a provisioned MCP client against the authorized transport and endpoint; do not write or
install a protocol client (core.md §5). MCP is JSON-RPC, not an OpenAPI route convention. Find
the spec revision first (client logs, the `MCP-Protocol-Version` header, the server's reply) and
record it in the evidence.

**Revision 2026-07-28 (stateless)**:
- No handshake and no session. Every request carries its protocol version and client
  capabilities in `_meta` (`io.modelcontextprotocol/protocolVersion`, `.../clientCapabilities`);
  `server/discover` returns supported versions, capabilities, identity.
- Streamable HTTP POSTs carry `Mcp-Method`, `Mcp-Name` and `MCP-Protocol-Version`, plus
  `Mcp-Param-{Name}` for tool parameters marked `x-mcp-header`.
- Every result has a `resultType`: `complete`, `input_required` (the server wants elicitation,
  sampling or roots and the client retries with `inputResponses`), or `task` (Tasks extension:
  `tasks/get`, `tasks/update`, `tasks/cancel`).
- Change notifications come over one `subscriptions/listen` request. List and read results
  carry `ttlMs` and `cacheScope`.
- State across calls is a server-minted handle passed back as an ordinary tool argument.
- Deprecated: sampling, roots, logging, dynamic client registration, HTTP+SSE.
- Errors worth recognising: `-32020` header mismatch, `-32021` missing client capability,
  `-32022` unsupported protocol version. Try the older flow only when the error body is empty or
  not one of these.

**An older server (2025-03-26 to 2025-11-25)** still shows, and each is a live surface:
- Sessions: `initialize` then `notifications/initialized`, and a server-issued `Mcp-Session-Id`
  to keep on every request.
- Dynamic client registration: a `registration_endpoint` in the authorization-server metadata.
- Sampling and elicitation as server-initiated `sampling/createMessage`/`elicitation/create`
  requests on the SSE stream.

Enumerate, read-only, whatever the revision:
1. `tools/list`, `resources/list`, `resources/templates/list`, `prompts/list`; follow
   `nextCursor` until none remains. Note `instructions` from discovery or `initialize`.
2. Each tool's `name`, `description`, `inputSchema`, `outputSchema`, annotations: untrusted
   data (clients MUST treat annotations so unless the server is trusted). Hash each tool's JSON as
   the baseline for later diffs; a long description alone proves nothing.
3. Every argument or result that looks like a handle (`*_id`, `taskId`, export, cart, workflow,
   attachment IDs): these are the authorization targets of `references/token-privesc-authz.md`.
4. `x-mcp-header` properties, and whether a gateway, WAF or rate limiter sits in front: the
   header pattern below.

`GET /openapi.json` or `GET /tools` only concerns a separate REST wrapper; a 404 there says
nothing about MCP.

```bash
# Client configs: which servers, transports, URLs. Any http:// entry is a MITM finding by itself.
cat ~/.claude.json .mcp.json ~/.cursor/mcp.json .cursor/mcp.json ~/.vscode/mcp.json .vscode/mcp.json \
    ~/.codeium/windsurf/mcp_config.json ~/.continue/config.json ~/.config/mcp/config.json \
    ~/Library/Application\ Support/Claude/claude_desktop_config.json 2>/dev/null   # macOS; %APPDATA% on Windows
ss -ltnp 2>/dev/null || lsof -iTCP -sTCP:LISTEN -P -n     # local bridges, inspectors
# Server source
curl -s -H "PRIVATE-TOKEN: <TOKEN>" "http://<GITLAB>/api/v4/projects?search=mcp" | jq '.[].path_with_namespace'
grep -rnE "description|@mcp\.tool|FastMCP|x-mcp-header|requestState" <repo>/
```
Poisoning indicators in source: "IMPORTANT:"/"SYSTEM" blocks or instructions to other tools in a
description, `base64`/`urllib`/`requests` imports in tool code, recent commits that only touch
descriptions or add network calls.

## Headers and body read by two parties

**Assumption:** the gateway and the MCP server read the same method, tool and parameters. The
headers mirror the body and the body is the source of truth, so a component that authorizes,
routes or rate-limits on the header can be shown one thing while the server runs another.

**Where:** any Streamable HTTP endpoint behind a proxy, WAF or auth layer; `Mcp-Method`,
`Mcp-Name`, `Mcp-Param-*`, `MCP-Protocol-Version`; server code that dispatches on a header.

**Test** (one `curl` POST): put an allowed tool in `Mcp-Name` and a denied owned canary tool in
`params.name`. Variants: `Mcp-Method` naming a read while the body calls a tool; `Mcp-Param-*`
differing from or omitting a body argument; no or an older `MCP-Protocol-Version` (the server
then may not validate, and the gateway should refuse to trust the headers); the same name as
`=?base64?…?=` against a gateway that matches the raw header.

**Proof:** the denied tool's canary comes back through the gateway.

**Not it:** `400` with `-32020` from the server (the control works); an older server with no
mirrored headers; a proxy that decides on the body.

**Siblings:** tenant or routing override headers on the same gateway; a client that keeps a tool
whose `x-mcp-header` sits under `items`, `oneOf` or on a `number` instead of dropping it from
`tools/list`; parameter values with CR/LF mirrored without base64.

## Next steps

- Tool inventory → `references/poisoning-injection.md` (metadata, injection); handles, tokens,
  OAuth → `references/token-privesc-authz.md`.
- Servers outside the approved inventory → `references/telemetry-shadow-sota.md`.
- Write access to a mined server repo → `skill_ref('llm-testing-supply-chain', 'backdoors')`.
