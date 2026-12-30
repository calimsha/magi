---
status: accepted
---

# An actor that wants control records a request, which the pass applies while it stands

Control has one writer, the coordinator's pass (ADR-0047): it decides gates, closes rows and stops the run. The
operator and the planner also want such acts, and they decide on what they read a moment ago. By the time the pass
comes to it the gate may be decided, the stage over or the session gone.

## Decision

**The ask is a record.** The operator's control acts, and the planner's when it opens an audit surface or withdraws a
goal, are recorded as a `request`. A request holds the events it asks for and, where they apply, the ledger position
it was decided at and the run or session it is meant for. Raising a running worker's budget is the one request that
names a command instead of events.

**The pass applies it while it stands.** The pass takes the open requests oldest first. Within the write itself it
judges whether what the request names is still what its author saw: the same opening of the gate, the same stage of
the row, the same session, the same run. If so, it writes the events as the author's.

**It is settled once.** One receipt says `applied`, `refused` with the reason admission gave, or `lapsed` because
something moved.

**The asker does not wait for the pass.** The command answers with the position of its request. What became of it is
read from the ledger.

**With no run live, the command applies its own request.** It takes the coordinator's lock for that. A decision on a
pending gate and a stop wait instead for the next run's first pass.

Workers write no `request` record. Their leases and bookings are claims, which one write takes or refuses in the call
(ADR-0047).

## Considered options

- A command file the coordinator reads: a restart loses it, and it says nothing of the ledger the command was given
  on. The file that exists carries only a nudge.
- The command waits for the pass: the caller would hang behind the pass's longest wait.
- The pass applies a request without judging it in the write: a decision could override what moved since it was typed.
- A mark for each step, recorded, applied, delivered: what reached a session is already told by its cursor (ADR-0049).
- A kind of record per act: one record and one table serve both askers.

## Consequences

A request bound to a run or a session is lost with it, on purpose. An operator who still wants the act types it again.

`docs/architecture/ledger.md` tells the record and what each act is judged by.
