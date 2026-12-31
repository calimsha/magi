---
status: accepted
---

# The planner's session reads with tools and proposes through the registry

The operator wants to talk to a model that knows the engagement: ask what a finding rests on, or have it suggest the
next command. A model that could also run commands would be a second pilot, and one that a target's text can mislead.

## Decision

The operator talks to the planner's session (ADR-0030), in a thread. While the planner's session is on, a live run
answers him. When no run is live, the web starts a process that does, where runs start. A run started without a planner
answers nothing.

**It reads.** Its tools read the ledger, the coordinator's log and the engagement's files, and a source file of a
repository in the pod. They never read `creds/`, `vpn/` or `artifacts/`. A file is
read as it stands, but the brief, in which a provided secret is its reference.

**It proposes.** In a turn that holds a message of the operator's, whether the message opened it or reached it on the
way, it can write a *card* for an act of his: one command of the registry with its arguments. Only the commands on a
fixed list can be proposed. The card is checked when it is made and again when the operator approves it, and the approval
runs exactly the stored arguments.

**Inside a run it also directs.** Its directives are typed records that take effect without a card where the settings
let them (ADR-0030). A turn outside a run has none. It can still replace the planner's own picture of the engagement.

## Considered options

- One answer from a fixed digest, with commands read out of its text: it could look nothing up, and a wrong command
  would show only at the click.
- An assistant that runs commands or works in the pod: a second coordinator that passes by the workers' checks and
  gates.
- A reader that proposes cards: chosen.

## Consequences

A command added to the proposable list, or a directive added to `coordinator.planner_directs`, lets the model reach
further. Both are decisions about security. `docs/security.md` states what holds.

The spend on the turns that the operator's messages open does not count toward the run's ceiling, and has none of its own.

A card that interrupts, ends or extends a running session is bound to that session and does nothing once it has ended.
