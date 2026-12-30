---
status: accepted
---

# An ending has a cause, and only the work's charges its row

Sessions end for many reasons. The model may be done, its provider may be down, or MAGI may have set a limit. A row
that is tried too often without result is given up. If a provider's outage counted as a try, an outage of an hour
would give up rows nobody had worked.

## Decision

**Every ending carries one of five causes.** They are the *work* (the model ended its session or its own conduct
reached a limit), the *provider*, the *runner*, the *harness* (a limit or a restart of MAGI's own) and the *operator*.
The cause is named where the ending is made and is passed on unchanged. No reader guesses it from the name of the
ending.

**Only the work charges the row.** An ending of another cause uses up none of the row's tries.

**The other causes have bounds of their own.** A binding that keeps failing for a stage is passed over. After a
model's refusal its whole provider family is passed over for the row. A row whose sessions keep ending on the
harness's limits is held for the operator, and so is one with no binding left. Neither is given up.

**An error text nobody recognises is the provider's.**

**A row's pod work ends only with cause.** These are the row's close with a verdict, the operator's cancel, a cut by
the rules-of-engagement window, and the stop or close-out of the run. A hold or a restart leaves the jobs of a row's
handler running for its next session. A pipeline counts as ended only once its job is known to be gone.

## Considered options

- An unrecognised error charged to the row: it would pay for the provider's failure.
- Every limit charged to the harness, or every limit to the work: a session that burns its calls in circles would cost
  nothing, or a full context would cost a try.
- A session the planner ends charged to the work: the model did not choose it.
- The cause worked out by each reader: two readers would come to differ.
- A row with no binding left set aside: the run would count it as finished, and its work would be out of reach.

## Consequences

A run that meets an outage waits, holds its rows or ends `paused`, and spends none of their tries.

An open row that is held leaves a coverage goal unmet (ADR-0041).

`docs/architecture/sessions.md` tells which ending has which cause.
