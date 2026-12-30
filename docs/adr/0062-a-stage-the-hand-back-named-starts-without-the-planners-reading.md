---
status: accepted
---

# A stage the hand-back named starts without the planner's reading

The planner may keep, change or replace a row's next stage (ADR-0044). A row that waits for it loses the time of a
planner turn between two stages. The session that hands back knows its target best, and where it named the next stage
the planner seldom changes it.

## Decision

**A named stage does not wait.** It starts in the next pass with a free slot, and the planner reads the hand-back
beside it. When the planner thinks otherwise, a stage it writes before the start takes the named one's place, and a
steer reaches the session after it.

**A stage that waits for a place is shown to the planner again.** Each turn that reads a record of its host shows the
stage with its age and what the host gained since it was written: findings, dead ends, credentials and achieved
attempts. The start waits for none of it. A `queue` that names such a row is refused until the planner has answered the
stage, by keeping it, amending it or putting another in its place.

**Everything else waits for the planner's reading.** After a hand-back that named no stage, a rejected verdict or a
scout's landing, and when a host's row is new, nothing begins until the planner's turn on that record is over, or
five minutes have passed. Other rows take the free place meanwhile. What the row already owes,
such as a revision of a draft, does not wait. Without a directing planner nothing waits.

**A card holds the row.** In `supervised` mode the planner's answer is a card, so a named stage waits there too. In any
mode the planner may propose a stage as a card when the operator writes to it. While such a card is open nothing of the
row's next stage starts, named or not, until the operator answers.

**The hand-back's record tells the two apart.** The ledger stamps it when it writes the stage it names.

## Considered options

- Every next stage waits: over finished runs a wait took 0.3 to 1.2 minutes at the median and 12.3 on one row, and the
  planner left the stage as it was in 104 of 123 cases.
- A shorter bound: a slow turn would still be paid for, and an unnamed stage would start unread.
- No wait at all: where nobody named a stage, the planner's reading is what chooses it.
- A named stage starts at once in `supervised` mode, or beside an open card, as well: the operator would be asked about a
  row that runs already, and his approval would be refused.
- An old stage waits for the planner's turn on what its host gained: a place would stay empty for a reading that seldom
  comes later than the start.
- An old stage is dropped and the row's stage derived anew: a session runs all the same, without the plan of the session
  that knew the target.
- A queue that names such a row is taken, and its reply tells what the host gained: the row starts before the planner has
  weighed it.

## Consequences

A stage the planner would have replaced may run, an old one among them. The planner can steer or interrupt its session,
and writes the next stage at its hand-back.

A row whose hand-back named nothing can lose up to the bound between two stages. At 0 nothing waits, but for a row with an
open card.

`docs/architecture/stages.md` tells the wait.
