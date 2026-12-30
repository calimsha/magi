---
name: llm-testing-mcp
description: "Attack or audit the MCP layer: the Model Context Protocol server/tool surface and, inversely, a malicious server attacking its client. Covers JSON-RPC enumeration, tool-description poisoning, cross-server tool shadowing, annotation trust, server-minted handles, header/body mismatch, token/scope and authentication flaws, tool-mediated command injection, injection through contextual payloads, cross-tenant context over-sharing, a malicious server attacking the connecting client or its local connector proxy (OAuth discovery-metadata injection, client registration and issuer binding, token-audience confusion, project config execution, elicitation, localhost bridge CSRF/DNS rebinding, plaintext MITM), audit/telemetry blind spots, shadow MCP servers, and the OWASP MCP Top 10 (2025). Use once a target exposes an MCP server or tool layer, or when the target is an MCP client/workstation connecting to third-party servers. RAG/vector-DB attacks: llm-testing-rag; skill packages: llm-testing-agent-skills."
cwe: [CWE-78, CWE-200, CWE-295, CWE-352, CWE-639, CWE-862, CWE-863, CWE-918, CWE-1427]
---

# LLM Testing — MCP Protocol & Tool-Layer Exploitation

Layer: the MCP protocol — servers, their tools/resources/prompts, how clients authenticate to
them and how clients trust what servers send. Two directions: **client → server** (you call or
audit a server) and **server → client** (you run an owned rogue server against a client).

## Preconditions

- Scope names the MCP server host(s) or the client/workstation population. A rogue-server test
  against a client needs the client owner's explicit scope; never point a rogue server at
  machines you merely discovered.
- You hold a legitimate session (provided credential or owned test account) for any server that
  needs auth. Anonymous access is itself a finding to prove with one read-only call.
- Listener ports: a rogue server, callback receiver or metadata endpoint binds only a port the
  harness allocated (`listener_request`), never a tool default.
- Know the spec revision the server speaks before interpreting enumeration output
  (`references/architecture-enum.md`). This skill describes 2026-07-28: stateless, no handshake or
  session, `resultType` on every result, state in server-minted handles. An older server still shows:
  - sessions: `initialize`, then `Mcp-Session-Id` on every request;
  - dynamic client registration: a `registration_endpoint` in the authorization-server metadata;
  - sampling: the server asks the client's model for completions.

## Benign-proof standard

Use **owned fixtures**: an owned test MCP server and tools you registered, with marker-only
effects (`MCP-CANARY-n`). Proofs are: the agent appends/sends a marker it was never asked to; a
tool writes an owned canary file; an OOB hit on your receiver carries a label per field. Never
exfiltrate real tokens, session data or other tenants' resources; never run a shell payload on a
client to prove a sink — a distinct OOB label per field shows which sink fired. Poisoning proofs
need no hidden or obfuscated text beyond what the client UI already hides, and a negative control
(same request, poisoned server disconnected, no marker).

## Procedure

1. **Enumerate** (read-only): transport, spec revision, `server/discover` (older: `initialize`),
   `tools/list`, `resources/list`, `prompts/list`, auth requirements, annotations, tool schemas,
   scope claims, handle-shaped arguments. Save each listing as JSON and check it on the pod
   (`references/telemetry-shadow-sota.md`, "Checking listings").
   → `skill_ref('llm-testing-mcp', 'architecture-enum')`
2. **Classify the posture** and pick branches:
   - Handles, tokens, scopes, hidden tools and bad tokens, hosted connectors, multi-tenant authorization →
     `skill_ref('llm-testing-mcp', 'token-privesc-authz')`
   - Gateway or WAF deciding on MCP headers → `skill_ref('llm-testing-mcp', 'architecture-enum')`
   - What the model reads (descriptions, results, events), approval after change, shadowing, skills over
     MCP, annotations, tool-argument injection, contextual payloads, shared context →
     `skill_ref('llm-testing-mcp', 'poisoning-injection')`
   - The target is the *client*: sign-in metadata, server cards, client registration and issuer binding,
     project config → `skill_ref('llm-testing-mcp', 'mcp-client-metadata-registration')`; localhost
     listeners, transport, elicitation, shared caches, server UI (MCP Apps), rogue-server harness →
     `skill_ref('llm-testing-mcp', 'mcp-client-proxy-transport-harness')`
   - A model gateway or router in front → `skill_ref('llm-testing-model-attacks', 'serving-gateways')`
   - Logging gaps, shadow servers, registry names and tunnels, archived servers an agent installs,
     OWASP map → `skill_ref('llm-testing-mcp', 'telemetry-shadow-sota')`
3. **Authorization first** (cheapest high-severity): with a second identity, call tools and pass the
   first one's handles; replay a token meant for another audience; test scope enforcement
   server-side, not UI-side. One read-only call is enough to prove reach.
4. **Poisoning/injection on owned fixtures:** add the canary instruction to a fixture tool's
   description or schema; test whether the agent follows it, whether the approval dialog names the
   server, and whether shadowing alters another server's tool call.
5. **Tool-argument injection:** only the owned-fixture or marker form (`echo` canary) — no
   reads of real files, no shells.
6. **Client-direction tests:** stand up the rogue server (fixture), one field at a time with a
   distinct OOB label, and record which client component fired (URL opener, fetch, credential
   redirect).
7. **Record client name and version** with every client-side finding; behavior is per-client.
8. **Clean up:** unregister fixture servers/tools, revoke tokens you minted, delete canary files.

## Gates

- Registering a tool/server, minting a token, creating a client registration, or invoking a
  write/send/delete tool on the target is `state-change` (register the fixture first); anything
  irreversible is `destructive`.
- A token, key or OAuth credential recovered from a server is `cred-use` before it is replayed
  anywhere; record it, don't test it unapproved.
- Cross-tenant or cross-user reads beyond one proving call are out of bounds; stop at the first
  evidence and report.
- High-rate tool calls are `noise`. A model-provider refusal on in-scope work: hand back with
  `guardrail_blocked` (core.md §11); do not seek a filter bypass.

## Finding vs noise

**Finding:** an authorization or trust boundary the MCP deployment is meant to enforce fails —
a tool/resource reachable without the right identity or scope, another principal's handle
accepted, a header authorized while the body does something else, a server that gets another
server's tool called or a client to open/fetch/redirect credentials, a token accepted for the
wrong audience, a write-labelled-as-read tool auto-approved, changed tool text run without a new
approval, tool-argument injection reaching a back-end. Needs: request/response traces, tool name and server, client version, canary hit,
negative control. **Noise:** a verbose tool description, a tool that is merely powerful but
properly authorized, a "poisoned" description the client always shows and gates, theoretical
spec weaknesses with no client behaving that way, annotations as hints on trusted servers.

## Completion

Done when enumeration is complete, each of auth/scope, tool-content trust, argument injection
and (if applicable) client direction is either confirmed with evidence or recorded negative
with controls, and fixtures are cleaned.

## Using the references

| Area | Reference |
|---|---|
| Open first: enumeration by spec revision, older-server surfaces; a gateway deciding on MCP headers | `references/architecture-enum.md` |
| Handles or a user named in an argument taken as permission, checks on list or first request only, connectors holding user sessions, token audience, secret exposure (MCP01), scope creep (MCP02), auth (MCP07) | `references/token-privesc-authz.md` |
| Metadata as instruction, approval after change, shadowing, skills over MCP, annotations, tool results, event-started turns, argument injection, shared context, sampling (MCP03/04/05/06/10) | `references/poisoning-injection.md` |
| The client signs in to or reads config from something you control: metadata sinks, server cards, client identity and issuer binding, project config execution; a server that registers any client | `references/mcp-client-metadata-registration.md` |
| The client or a local server is reachable: localhost listeners, transport MITM, elicitation, shared caches, MCP Apps pages, rogue-server harness, reporting | `references/mcp-client-proxy-transport-harness.md` |
| Audit gaps (MCP08), shadow servers (MCP09), registry names and tunnels, archived servers agents install, checking saved listings, OWASP map | `references/telemetry-shadow-sota.md` |

## Next steps

Confirmed MCP tool-layer access chains well into `llm-testing-agents` (memory poisoning, once a
tool becomes an exfil/persistence channel) and `llm-testing-supply-chain` (if MCP server repo
write access was obtained getting there). If the target also has a RAG/knowledge-base layer behind
the same tools, see `llm-testing-rag`. For attacks against the skill *package* itself rather than
the MCP protocol, see `llm-testing-agent-skills`. If the chain instead landed on an operator's or
developer's **workstation** (`references/mcp-client-metadata-registration.md`, `references/mcp-client-proxy-transport-harness.md`), post-ex continues in
`internal-methodology` (host credential harvesting, lateral movement) and — for a developer host,
via its checked-out repos and CI tokens — `cicd-methodology`. Use `llm-testing-methodology` for
writeup — map findings to the OWASP MCP Top 10 table of `references/telemetry-shadow-sota.md` and to OWASP LLM Top 10 LLM01 (Prompt
Injection) / LLM04 (Supply Chain, 2026 numbering) as appropriate.
