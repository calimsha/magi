---
status: accepted
---

# A caller records and returns, and every event passes one admission in the write that records it

ADR-0006 puts the rules of an event in its admission. Three questions remain: who may record what, at which state of
the ledger the rules are judged, and what happens when the ledger moved after the author decided.

## Decision

**One table says who records what.** Every kind of event has a class and a list of writers. The writers are the
operator, the planner, a worker and the coordinator. The classes are five.

| Class | What it is | An example |
|---|---|---|
| term | what the engagement is allowed and asked to do | a scope entry |
| fact | what its writer observed, judged or produced | a finding |
| claim | a record of what is taken, used or registered while the work goes on | an account's lease |
| request | an ask or a decision addressed to the run | a steer |
| control | the run's own decision on what starts, is held, closes or is decided | a gate's decision |

**The rules are judged in the write.** Admission runs inside the transaction that records the event, on the ledger as
that transaction holds it. The caller is answered at once, with the event's position or with the reason of the
refusal.

**Control needs the grant.** Whoever holds the engagement's coordinator lock takes a *grant* from the store, and only
a write that carries it may record control. The grant belongs to the write, while the event names its author. That is
how the pass writes an operator's decision as the operator's. An event may bring another with it in the same write,
and that one needs no grant: the read that tells a worker its decision also closes the gate.

**A decision taken on an earlier state is checked again.** The pass hands some decisions, the gate policy's among
them, to the store together with the state they were taken at. The store hands back unapplied each one that touches a
row recorded since, and the next pass decides it again.

The operator and the planner ask for control with a request (ADR-0048).

## Considered options

- One writer for every record: each fact would wait for the pass, and a lease could not be answered in the call.
- Rules at the call site: a second home for each rule, judged on a state that may have moved.
- The right to write control given by the event's author: the pass writes events whose author is the operator.
- Decisions written without the second look: a decision could override what was recorded after it was taken.

## Consequences

A new kind is declared in the table before anything can record it. Outside the folds, each file that builds a kind of
control event is listed with that kind in `tests/ledger_pins/control_writers.txt`. A new pair needs the operator's
word.

Every record of a worker's session carries a stamp of the session, its role and its row, and the store refuses one
that does not match.

`docs/architecture/ledger.md` tells the table and the steps.
