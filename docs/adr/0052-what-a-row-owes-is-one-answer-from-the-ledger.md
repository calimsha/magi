---
status: accepted
---

# What a row owes is one answer from the ledger, in its kind of work's order

Many things can come next for a row: a queued stage, a draft to revise, an open facet, a review of its verdict, its
close. If each part of the coordinator decided its own share, two could start different work for the same row, or none
would.

## Decision

**One function answers.** For one row it lists the steps the row owes, each with what it waits for. It reads the
ledger and a few settings, writes nothing and remembers nothing.

**A step is one session or one record.** Each kind of step has one condition under which it is owed.

**One table row holds a kind of step.** It says when the step is owed, what it waits for, who asks for it, what makes
its assignment, whether its session works aside, whether it goes on with what is in course, and who produced the
start. The step keeps its kind until the start is recorded.

**The kind of work gives the order.** A default order serves most: what the row already owes first, then the stage
that was named, then the open facets, then the review of the verdict and the close. A kind of work's file says only
how it differs. OSINT, a flag hunt and a red team leave out the verdict review. The last two work the target before
they settle the records.

**A row takes the first step that does not wait.** A waiting step holds back itself and no other.

**Sessions and closes are taken separately.** The allocation takes the first step that runs a handler. Another part of
the pass takes the review and the close, so an ended row closes without needing a free place for a handler.

The order says nothing about permission. Which starts the phase of the run refuses (ADR-0041) is decided elsewhere.

## Considered options

- One order in code for each situation, such as a settling run: the same steps in several lists.
- Marks beside the ledger, such as "cleanup was started": a restart would have to rebuild them.
- What each phase may start, written in the kind of work's file: this is a guard on every engagement.
- One function and an order per kind of work: chosen.

## Consequences

A special case of scheduling is a place in an order. A file can leave out two kinds of step only, the CVE stage and
the verdict review. A new sort of step is a new row of the table, not an exception in another's.

The order ranks steps, not leads. A flag hunt is not led along the shortest way to its flag by it.

The red team's order is provisional.

`docs/architecture/stages.md` tells each kind of step and its condition.
