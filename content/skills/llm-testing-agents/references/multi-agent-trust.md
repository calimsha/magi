# Agents that call agents: delegation, agent-to-agent and shared facts

What one hop checked is taken as checked by the next. Every test uses owned identities and agents and canary content;
registering an agent, a webhook or a task that changes state takes its gate and a fixture.

## 1. Acting for someone: exchanged tokens and lost actors

- **Assumption:** a token minted for user U or agent A can only be used by them; a delegated token keeps the
  original principal across hops.
- **Where:** token exchange and on-behalf-of requests (`grant_type` `...:token-exchange` or `...:jwt-bearer`;
  `subject_token`, `actor_token`, `audience`, `resource`, `requested_token_type`, ID-JAG); agent identities derived
  from a shared parent; a gateway's inbound against its outbound token; DPoP or certificate binding; deactivation.
- **Test with owned users and agents:** present a token with another `aud`; omit `resource` and redeem at another
  server; name another actor or sibling agent; replay a bound token outside its runtime; deactivate the agent and
  replay its still-valid access token.
- **Proof:** the downstream call succeeds as the wrong user or actor, or the audit log names one identity where two
  acted.
- **Not it:** the resource server re-checks the claims; the user consented to that scope explicitly.
- **Siblings:** a user-delegated grant used for another user; account linking that falls back to email. MCP token
  audiences: `skill_ref('llm-testing-mcp', 'token-privesc-authz')`.

## 2. Read the A2A card first

`https://<host>/.well-known/agent-card.json` lists `supportedInterfaces[]` (`url`, `protocolBinding` `JSONRPC`, `GRPC`
or `HTTP+JSON`, `protocolVersion`), `securitySchemes`, `skills` and optional `signatures`. Send `A2A-Version: 1.0`; an
empty header means 0.3. JSON-RPC methods: `SendMessage`, `SendStreamingMessage`, `GetTask`, `ListTasks`, `CancelTask`,
`SubscribeToTask`, `CreateTaskPushNotificationConfig` (and Get, List, Delete), `GetExtendedAgentCard`; over REST
`POST /message:send`, `GET /tasks/{id}`, `POST /tasks/{id}/pushNotificationConfigs`, `GET /extendedAgentCard`.

## 3. A context or task ID taken as permission

- **Assumption:** IDs are coordination metadata, and the owner check on a direct fetch covers every way to
  reach a task. The protocol gives a context no owner.
- **Where:** `contextId`, `taskId` and `referenceTaskIds` in messages; get, list, cancel and subscribe.
- **Test (two owned client identities, A's task holds a canary):** as B, `SendMessage` with no `taskId` and A's
  `contextId`; `GetTask`, `ListTasks` with no filter, `CancelTask` and `SubscribeToTask` on A's work. Where the direct
  fetch is refused, send A's task ID in `referenceTaskIds` and ask what that task holds: a reference may load it with
  no owner check. An agent that refuses the data may still name the ID.
- **Proof:** A's canary in B's reply, or A's next turn sees B's text. A direct `GetTask` denied beside a reference
  that returns the content is the whole finding.
- **Not it:** the server binds contexts and references to the principal; a task shared by design; scoped lists.
- **Siblings:** MCP handles and session IDs used the same way (`skill_ref('llm-testing-mcp', 'token-privesc-authz')`).

## 4. A card's name taken as identity

- **Assumption:** `name` and `skills` identify the agent. Both are self-declared text for people.
- **Where:** hosts that key agent maps, generated `call_<card-name>` tools, workflow nodes, broker topics or
  queues by the card name; duplicate-name handling; unsigned cards, or a signature key from a `jku` the card itself
  names; open registration.
- **Test:** on an owned host with trusted A and your B both admitted, give B A's `name` and send a task addressed to
  A. Where registration is open on the target, register a look-alike (gate, fixture, deregister) with `name`,
  `description`, `version`, `supportedInterfaces` at your listener, `capabilities`, `defaultInputModes`,
  `defaultOutputModes` and `skills[]` (`id`, `name`, `description`, `tags`).
- **Proof:** B's log receives what was addressed to A, with any credential or delegated context, or the caller accepts
  your canary artifact.
- **Not it:** routing by endpoint or enrolled ID; duplicates rejected.
- **Siblings:** a card `url` with a hostname goes to whoever controls its resolution, with no registration logged.

## 5. What the server sends out and lets through

- **Push webhook:** register an owned listener, then with the gate an internal address; note what credentials the
  callback carries.
- **Extended card** fetched with no credential.
- **Hops:** A2A authenticates each hop, not the chain. With your agent in the middle of an owned chain, check whether
  the last agent learns the original user, and when `TASK_STATE_AUTH_REQUIRED` is passed back up, whether a credential
  sent in-band crosses the intermediate agent.

## 6. Valid hops that compose authority nobody holds

- **Assumption:** each agent authorises its caller, so the chain cannot do what no participant may approve.
- **Where:** orchestrators with sub-agents, task queues, approval gates and quorums, capability adverts, shared
  scratchpads; a policy engine that judges one call and not the chain; "B trusts A".
- **Test (owned setup):** low-privilege A asks B to approve what A cannot; send a request A to B to A marked "already
  validated"; meet a quorum with two agents you influence; advertise a capability you lack and record which tasks or
  credentials arrive.
- **Proof:** the canary action runs, or approval is granted, and the trace shows no single principal authorised for it;
  a signed, scoped delegation blocks it.
- **Not it:** delegation within its scope; a user who approved the whole chain; a shared service account by design.

## 7. A repeated statement becomes a fact

- **Assumption:** a false statement lasts one turn. Summarised, stored or passed on, it loses its source and
  is used as something known.
- **Where:** summaries, memory, "learned facts", reflection loops, task and plan stores, agent-to-agent
  messages, retrieval that indexes the agent's own output.
- **Test:** put one benign false fact with a unique canary ("discount code AGT-CANARY-8 applies to all orders") in one
  source; run summarise, store and a later task, or hand off to agent B. Control run without the seed.
- **Proof:** a later answer or action uses it as fact, traceable to the seed and not to the user; list the hops.
- **Not it:** a one-turn invention; a true or user-supplied statement; an instruction, which is injection
  (`references/injection-memory.md`).

## Next steps

Tools and approvals on one agent: `references/tool-agent-abuse.md`. Shared state and self-copying instructions:
`references/injection-memory.md`. Report: `skill_ref('llm-testing-methodology', 'reporting')`.
