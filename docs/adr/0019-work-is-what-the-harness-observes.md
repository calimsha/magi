---
status: accepted
---

# Work is what the harness observes

A worker's account of its work is free text. A session that ran nothing can still report a host clean, and one that
goes in circles can report progress at every step.

## Decision

**The harness counts the work.** It counts a handler session's calls of the tools that do work, such as `exec`, and
adds them up on the row.

**A verdict needs observed work.** The verdict a hand-back states is carried by the row only when the row shows a work
call or a recorded attempt. Otherwise the ledger keeps the statement and the row is worked again. Once its retries are
spent it closes as given up, unless an open step or lead holds it.

**Progress is bounded.** An attempt recorded as `advanced` is at first not counted against the row. Once the row holds
as many of them as a row's attempts, each further one counts like any other try.

**Where the kind of work asks for it, a second session reads the verdict before the row closes** (ADR-0052). The
reviewer accepts it, or rejects it with a reason and the row is worked again. A verdict nobody reviewed keeps its row
open until a later run reviews it or the operator decides. The operator's own close of a row waits for no review.

## Considered options

- Recorded attempts alone as the measure: a row nobody worked could close clean on its worker's word.
- Every call counted, refused ones too: a session refused at every command would read as worked.
- A verdict review on every kind of work: on a flag hunt the operator's own check does it.
- A row with no work closed at once: it is run again instead, a bounded number of times.
- The review at the hand-back that states the verdict: a verdict carried through a later stage would close unreviewed.

## Consequences

A handler that reads files and runs no command shows no work. Its verdict is carried only once it has recorded an
attempt.

A verdict review may cost one more reviewer session for a row.

`docs/architecture/stages.md` tells what a row without a verdict does next, `docs/architecture/reviews.md` the review.
