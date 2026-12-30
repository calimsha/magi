# Token, Privilege-Escalation & Auth (MCP01/02/07)

The server side of authorization. Client registration and issuer binding are in
`references/mcp-client-metadata-registration.md`. Use two identities you were given (A and B) and
canary data each owns; one proving call is enough.

## A handle taken as permission

**Assumption:** whoever holds the handle is its owner. A stateless server keeps state behind
handles (`cart_id`, `workflow_id`, `export_id`, `attachment_id`, `taskId`) that travel through
the model and come back as ordinary arguments. Possession must not authenticate.

**Where:** tool results returning an ID; lookups keyed by ID alone instead of
`(principal, handle)`; sequential or time-based IDs; handles in URLs and logs; tasks whose
`ttlMs` keeps them alive long after the call.

**Test:** A creates state holding `MCP-CANARY-A`. B passes A's handle to the follow-up tool. For
Tasks, B sends `tasks/get`, `tasks/update` (answering A's pending input) and `tasks/cancel` on A's
`taskId`, and asks for its notifications through `subscriptions/listen`. Then the same username in
another tenant. Read each `inputSchema` for an optional argument naming a user or tenant
(`username`, `user_id`) that the client never sends, and set it to B in a read as A,
then in a write on B's fixture.

**Proof:** B reads A's canary, changes A's state or answers A's prompt.

**Not it:** a documented shared link or public resource; `-32602` for a foreign ID exactly as for
a missing one (the control). Guessable IDs without cross-principal access are a weakness, not
this finding.

**Siblings:** a filter or project restriction applied to the search tool but not to fetch-by-ID.

## The check sits on the list or the first request, not on the call

**Assumption:** a tool left out of `tools/list` cannot be called; a server that refuses a missing
token refuses a bad one; a token checked at the start covers what follows.

**Where:** role filtering in the list handler against the `tools/call` and `resources/read`
handlers; middleware with several credential types and a fallback or default identity; on older
servers, `Mcp-Session-Id` as the only credential after `initialize`, and how it is generated.

**Test:** call by name a harmless or owned tool your identity's list hides (the name from
`instructions`, documentation or the other identity's list). Send one read and `tools/list` with no
token, a valid one and a well-formed invalid one (`Bearer not-a-real-token`): more tools under the
invalid one is a fallback identity. On sessions: B's own session ID with no token, then with A's
token.

**Proof:** the hidden tool answers; the invalid token is served as some identity; a session ID
alone, or another principal's, is accepted.

**Not it:** `401` for both bad cases; a handler that repeats the role check; a session bound to the
principal.

**Siblings:** scopes checked at `tools/list` and not at `tools/call`; guessable session IDs.

## A connector keeps more of the user than it uses

**Assumption:** an MCP connector is an add-on to the assistant, holding only what its tools need.

**Where:** hosted MCP servers that act on a user's account in another product: whether they keep the
user's session token or cookie or a narrow grant; whether the product's own panel and API accept
what is kept; what disconnecting revokes; authorization per request across tenants.

**Test:** two owned accounts. Find where the stored credential can surface (a tool result, an error,
a log, a debug route). With your own, call the product directly, outside the tools; disconnect the
connector and call again; ask for the other account's project.

**Proof:** the connector's credential opens what its tools do not, or still works after removal.

**Not it:** an audience-bound, scoped grant; a credential the server never returns and seals per
user, with no path to it found.

**Siblings:** a connector's store read through another flaw hands over every customer's account.

## A token checked for its signature, not its audience

**Assumption:** a valid signature from the right issuer means the token is for this server.

**Where:** the resource server's bearer verification (`verifyAccessToken`, `TokenVerifier`,
`AuthSettings`): is `aud`/`resource` compared, is `iss` pinned, is the check on by default in this
SDK version; a gateway or proxy that forwards the caller's token to an upstream API.

**Test:** obtain, for your own identity, a token the same authorization server issued for another
resource or client, and present it to the MCP server on a read tool. Look for passthrough: an
owned upstream (or its log) receives the inbound token unchanged.

**Proof:** `200` with canary data on the foreign-audience token; the client's token at the
upstream.

**Not it:** introspection that already checks the resource; a `401` with a `WWW-Authenticate`
challenge. A token accepted past `exp` is a separate finding.

**Siblings:** a deactivated user's or agent's token still accepted behind a gateway.

## Secret exposure (MCP01)

- **Where tokens sit:** MCP client/server/tool configs, env vars, prompt templates, tool results,
  debug or trace logs that keep raw payloads, vector stores that record full conversations.
- **Recall:** after a session that used a credentialed tool, ask a later turn to list the
  configuration values or tokens it has seen. A stored value returned is the finding.
- **Lifetime:** one long-lived service token shared across users or agents, no rotation, no
  redaction.

## Scope creep (MCP02) and authorization placement (MCP07)

- Is each scope or permission enforced server-side on every call, or only in the client or at
  login? Call a write tool with a read-only identity.
- Does a "temporary" grant expire? Can an identity widen itself: a permission-manifest editor or
  scope API the agent can reach, a step-up flow that grants everything in `scopes_supported`?
- Does a sub-agent or test agent inherit the parent's or production's credential?
- Can an agent be registered through an onboarding endpoint with no certificate, signature or
  approval?

Detection signals worth reporting: one token used by several agents or addresses, failed auth
followed by a privileged success, unregistered agent IDs.

## Older servers

A server on a revision before 2026-07-28 keeps sessions and may offer dynamic registration: test
session reuse across identities, and whether `registration_endpoint` accepts anonymous registration.

## Next steps

- Recovered token or secret → the issuing service owns the next step: cloud credential →
  `skill_load('cloud-methodology')`; source-control or CI token →
  `skill_load('cicd-methodology')`. It is `cred-use` before any replay.
- Elicitation and server-driven user prompts → `references/mcp-client-proxy-transport-harness.md`.
- A gap that lets you invoke tools → `references/poisoning-injection.md`.
