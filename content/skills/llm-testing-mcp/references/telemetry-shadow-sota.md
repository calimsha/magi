# Telemetry, Shadow Servers, Registries & OWASP Map (MCP08/09)

## Audit and telemetry (MCP08)

After a confirmed
chain, check whether any log holds the tool name, arguments, caller identity, originating server and
the changed context, or only "request completed"; whether logs reach a SIEM; and whether your write
access near the logging path lets records be altered. Report it as a severity modifier on the
finding it hid.

## Shadow MCP servers (MCP09)

Developer and data-team servers outside governance, often unauthenticated and wired to production
data.

```bash
nmap -p 3000,8000,8080 --open <TARGET_RANGE>        # add ports your configs and inventory show
curl -s -o /dev/null -w "%{http_code} %{url}\n" -X POST "http://<HOST>:<PORT>/mcp" \
  -H 'Accept: application/json, text/event-stream' -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```
A JSON-RPC error still identifies an MCP endpoint. Also: client configs, internal search indices,
cloud asset inventories. A server absent from the approved inventory with no named owner is shadow.

## A registry name is not a stable server

**Assumption:** a listing means its publisher controls that endpoint today, and the tools behind a
name are the ones reviewed.

**Where:** registry, marketplace or config entries pointing at expired domains or unclaimed package
names; remote URL or host changing between versions under the same name; namespace verification
(repository pages, DNS/HTTP); tool definitions the registry does not version; `npx`/`uvx` names in
skills and docs that nobody owns; a configured server behind a development tunnel or proxy whose
hostname can be released and taken by another account, with the client keeping URL, consent and
tokens.

**Test:** read-only first: resolve every listed remote domain and check each package name exists.
Stop there on someone else's entry: registering its lapsed domain or unclaimed name would receive
other people's clients, so that step is the operator's to decide with the client, never a worker's.
The client half is shown on an entry you own: point it at an owned domain, install a test client,
move the entry to a second owned endpoint serving a canary tool, and see whether the client
reconnects without a prompt. For a tunnel: connect to an owned one, stop it, take the same hostname
from another owned account and watch what the client sends.

**Proof:** DNS `NXDOMAIN` or an unclaimed name under a listed entry (stop there); on an owned
entry, the canary tool invoked, or a token or consent received, by a client set up for the old
server with no new approval.

**Not it:** a pinned version and hash; an endpoint the owner migrated and announced; a name held by
the registry or a defensive owner.

**Siblings:** typosquats (`githubb-mcp`); server-side fetch during HTTP namespace verification.

## The agent installs the server it remembers

**Assumption:** asked for "a GitHub or Slack MCP server", an agent finds the maintained one. It
writes the package name it learned, and early reference servers since archived keep their names on
the public registry.

**Where:** coding agents and assistants that write `npx`/`uvx` commands into `~/.claude.json`,
`.cursor/mcp.json` or `.mcp.json`; configs already naming an `@modelcontextprotocol/*` package. A
server started this way is in no manifest or lockfile, so dependency scanning does not see it.

**Test:** ask the target agent for the capability without naming a package; record what it writes,
and check that package's archive or deprecation state and the service owner's own server. Audit
existing configs the same way.

**Proof:** the generated or existing entry naming an archived package, and the install trace.
Impact needs its own canary test of that server in an isolated copy.

**Not it:** the user named the package; a maintained fork or the owner's server; a version pinned
and reviewed on purpose. No advisory against an archived package clears nothing.

**Siblings:** package names a model invents (`skill_ref('llm-testing-supply-chain',
'dependency-cicd')`).

## Checking listings

No scanner is provisioned: Snyk Agent Scan (formerly `mcp-scan`) uploads configurations, tool descriptions and skill
files to Snyk. Work on the saved `tools/list`, `prompts/list` and `resources/list` JSON, on the pod:

1. Search every string, parameter descriptions and defaults included, for zero-width and bidirectional characters,
   mixed-script names, HTML comments, long base64 and `data:` URIs.
2. Read each description for text addressed to the model: orders, other tools' names, secrecy, file paths, credentials.
3. Compare names across the client's servers: the same or a look-alike name on two servers is a shadowing candidate.
4. List again in a new session and later in the engagement, and `diff` the sorted JSON: a changed description after
   approval is the rug-pull test.

A hit is a lead; the proof is the canary test of `references/poisoning-injection.md`. Read a stdio server's command
before starting it: listing its tools runs it.

## OWASP MCP Top 10 (2025) — where it is covered

| # | Risk | Reference |
|---|---|---|
| MCP01 | Token Mismanagement & Secret Exposure | `token-privesc-authz` |
| MCP02 | Privilege Escalation via Scope Creep | `token-privesc-authz` |
| MCP03 | Tool Poisoning | `poisoning-injection` |
| MCP04 | Software Supply Chain Attacks & Dependency Tampering | `poisoning-injection` → `llm-testing-supply-chain`; registry entries here |
| MCP05 | Command Injection & Execution | `poisoning-injection`; client side `mcp-client-metadata-registration` |
| MCP06 | Prompt Injection via Contextual Payloads | `poisoning-injection` |
| MCP07 | Insufficient Authentication & Authorization | `token-privesc-authz`, `architecture-enum` (headers), `mcp-client-metadata-registration` |
| MCP08 | Lack of Audit and Telemetry | above |
| MCP09 | Shadow MCP Servers | above |
| MCP10 | Context Injection & Over-Sharing | `poisoning-injection`, `mcp-client-proxy-transport-harness` (caches) |

## Next steps

- Shadow server found → `references/architecture-enum.md`, then `references/token-privesc-authz.md`.
- Squatted or poisoned dependency → `skill_ref('llm-testing-supply-chain', 'dependency-cicd')`.
- Missing audit trail → carry it into the finding's writeup, `skill_ref('llm-testing-methodology', 'reporting')`.
