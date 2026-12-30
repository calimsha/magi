---
status: accepted
---

# A helper's booking and its end are ledger events

A *helper* is a short session with one task, such as looking up a product's vulnerabilities. A handler books it, or
the coordinator does. If only the handler that waits for it knew of it, a restart or an ended handler would lose both
the question and the answer.

## Decision

**Two events tell a helper's life.** `helper.spawn` records who booked it, for which row, in which role and with what
task. `helper.return` records its end, whatever the end was: a hand-back, an error, a refusal, a cancel or a cut by
the end of the run. The return carries the summary and what the helper's sessions recorded.

**A booking is answered at once.** The handler's call returns the booking's id or the reason it was refused. The
coordinator starts the helper later, when a binding has a free slot.

**The coordinator books the research nobody has to choose.** When an open facet asks for the vulnerabilities of a
product, the coordinator books one lookup for that product, for all rows that run it. It does so while the run is
*working*, not under `roe.depth: recon`, and where the `cve` role has a binding. A lookup that failed is booked again
a bounded number of times. It charges no handler's budget.

**A lookup says what it researched in a typed label**, and a product's research facet is closed by a return that
carries it.

## Considered options

- The return alone recorded: a helper lost in a restart could not be told from one never booked.
- The product read from the summary's words: prose would decide what is closed.
- A booking asked of the pass and answered later: the handler would hold a receipt where it can have an answer.
- A booking refused while its binding is full: the handler would have to try again on a clock of its own.
- Research left to the handlers: a product nobody chose would stay unresearched.
- One booking for all products of a row: a vulnerability found would belong to none of them, and rows would look up
  the same product again.

## Consequences

Every booking has an end in the ledger, after a restart too, and a booking without one at a run's end is a breach the
run's invariants report.

A research facet whose lookups failed too often is closed by a ruling alone.

What a lookup's facts then start on each host is ADR-0053's. `docs/architecture/roles.md` tells the helpers.
