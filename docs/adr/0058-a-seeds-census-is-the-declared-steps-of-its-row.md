---
status: accepted
---

# A seed's census is the declared steps of its row

A *seed* is the row of a range, of a wildcard or of the hosts the scope names (ADR-0031). Before anyone reads it,
fixed pipelines sweep it. What a row owes is told by its checklists (ADR-0029). If the census were told by a record of
its own, there would be two answers to what a seed still owes.

## Decision

A seed's row holds one step for each pipeline that the checklists of its kind of work name, that fits the seed, that
the scan policy allows and whose source, where it calls one with a key, the operator asked for. The harness runs them
as it runs a host's (ADR-0056).

A step closes on the record of its run. A run that ended well, or had nothing to run on, is a result. One that failed
past its retries or was refused closes the step without a result. A refused one is run after all when the reason no
longer holds.

The phase of a step says who waits for it. A scout waits for the steps of the recon. Later ones run beside it. The
hosts are read in parts only when all runs are over but those marked as running aside, and the row closes only when
all are. Under `roe.depth: recon` a step that needs testing holds nothing.

Only the operator leaves a pipeline out, by ruling its step out before the run. A row whose steps are all ruled out
waits for his `close`.

## Considered options

- The planner rules steps out or has optional pipelines run: this would be a second record of what the seed owes.
- A failed run's step kept open: a session would have to answer for a scan it did not run. It closes without a result
  instead, and the operator can ask for it again.
- A step closed by a fact on the map: a domain without mail servers would leave its mail step open for good.
- The default-credentials pipelines left to the scout: whether the operator was asked would rest on a session.
- A census for a red team's range: the sweep of a private one is all that the harness runs there, and the rest is its
  scout's.

## Consequences

A kind of work whose checklists name no such step gets no census from the harness.

A pipeline that needs the result of one that was ruled out is recorded as not run. One that merely follows another
runs on what the ledger holds.

The checkpoint at the run's end (ADR-0038) names each step without a result.
