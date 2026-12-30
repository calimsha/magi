---
status: accepted
---

# A row's next stage is one ledger entry, and the coordinator's memory keeps only what the ledger does not hold

A handler's hand-back, the planner, the operator and the coordinator can each say what a row does next. If each kept
its word in a place of its own, every restart would have to find out which of them was current.

## Decision

The next stage of a row is one entry in the ledger, and a row has at most one. The operator, the planner and the
coordinator can each write it, and a new entry takes the place of the old. The entry says who wrote it, what the stage
is to do and which facets it works. An entry goes when its stage starts, when the row closes or when it is cleared.
The operator can clear any entry but the stage a hand-back named, which is the default.

The operator's entry outranks the planner's, which cannot replace it. When the operator or the planner changes the
stage a hand-back named, that stage is kept beneath the change. It comes back when the operator clears the change, or
when no planner answers for the row any more.

The coordinator's own memory of a row holds only what no other record holds, such as its counters. It is itself
recorded as an event.

## Considered options

- One place per author, and a memory in the coordinator that reconciles them: each new way into a row needs one more
  rule for which copy wins.
- One whole entry, replaced whole: chosen.

## Consequences

A restart reads the queued stage from this entry alone.

A start that is held or refused leaves the entry as it is, so the stage stands until it runs.

The entry holds no gate's decision. A decision stays with its gate (ADR-0049).

`docs/architecture/stages.md` tells how a stage is queued, held and started.
