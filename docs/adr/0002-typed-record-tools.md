---
status: accepted
---

# Workers record ledger events through typed `record_*` tools, not a generic `emit`

A worker's findings, attempts and map facts are ledger events with fixed fields. A model that writes an untyped object
learns the shape of an event only from its refusals.

## Decision

Workers record through typed tools, one per group of events: `record_map`, `record_finding`, `record_attempt` and the
others. The schema of each is generated from the event models, less the fields a worker never sets, so the model reads
every field and every allowed value before it writes. A request that waits for an answer, such as a gate or an
account's lease, has a tool of its own. No tool takes an arbitrary event.

## Considered options

- A generic `emit` with each kind described in its text: the model still writes an untyped object.
- One tool per event kind: easy to generate, but each session would carry a long list of tools.
- Typed tools beside `emit`: two ways to record one event, and the weaker models would keep to the untyped one.
- Typed tools alone, grouped: chosen.

## Consequences

A session is served only the tools of its role and of the kind of its row. A repository's session, for example, gets
no terminal session and no account to lease.

A new kind of event that workers record needs a tool that carries it.

`docs/architecture/worker-tools.md` tells the tools, `docs/architecture/roles.md` which role is served which.
