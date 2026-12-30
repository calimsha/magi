---
status: accepted
---

# A gate is identified by its handler and its step; an operator ask's subject is a dedupe rule over that identity

A gate is opened, decided and closed by separate events, so each event must find the gate it is about. A question put
to the operator twice must also not stand twice. These are two rules, and only the first says which gate is meant.

## Decision

An opening, a decision and a close find their gate by its handler and its step. A decision or a close that names no
step is for every open gate of the handler. The ledger's state holds the open gates, pending or decided. A closed gate
leaves them, and its past is read from the gate history, which the folds of the gate events write (ADR-0034).

Whether a new ask repeats an old one is told by its kind and its subject. In a worker's request each thing it names is
compared for itself. That rule decides whether a gate is opened. It never decides which gate an event belongs to.

What an approval covers is read from the typed facts the gate names, not from its step (ADR-0043). The step still
counts where there is no fact to compare: two requests of one kind that name nothing are the same request when their
steps are the same. It also counts for the approvals whose step the harness writes itself, such as a pipeline's.

## Considered options

- Kind and subject as the identity of an operator's ask: a reworded question would close the older one. But every
  decision and close names a step, and `approve --step` selects by it. One section would then have two identities, and
  they would drift apart.
- A matching rule in each reader, kept in agreement by tests: they would agree only on the histories the tests hold.
- One identity for the fold, and the dedupe as a rule over it: chosen.

## Consequences

A reader that needs a gate after it closed asks the gate history and builds no matching rule of its own.

`docs/architecture/gates.md` tells how a gate lives and how asks repeat.
