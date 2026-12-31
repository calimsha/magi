---
status: accepted
---

# A row's facets are the list of what it must answer

"This host is done" is worth only as much as the list it was held against. If the leads, the steps of a checklist and
the worker's own ideas each had a list, none would say what a row still owes.

## Decision

**A *facet* is one thing a row must settle.** It may be a step a checklist declares, a lead (ADR-0023) or an entry
point the census of a repository found. One reading of the ledger gives a row's facets, whatever they come from. A
lead keeps its finding's id there.

**A facet has a closer, set by its declaration.** It is a typed answer, a record of the ledger such as a finished
lookup, the run of a pipeline (ADR-0056), or tries. A facet that tries close is also closed by a finding or a dead end
that names it. When the declaration changes, an open facet takes the new closer. Only the row's own handler, or its
scout for a step of the recon, answers a facet by name. A step about the host that asks for a fact is also closed by
that fact on the map, whoever recorded it.

**A worker may say that a step does not apply, but does not decide it.** A facet that asks for an answer then waits.
The planner accepts or refuses the reason, and the operator can do either and can reopen any facet. Where no planner
directs, the operator alone rules. The planner cannot rule out what the operator opened, reopened or refused to drop,
what the census opened, nor a step that a pipeline's run closes.

**An open declared step or lead keeps its row from closing as covered.** A hand-back that states a verdict meanwhile
is taken, and the reply names what stands in its way. The verdict is carried once that is settled. Only the operator
can close such a row as covered. Something a worker tried under a name of its own does not block, and neither does a
facet of the census.

A dead end with a condition makes a facet that tries close *dormant*: it owes nothing until the condition is met.

## Considered options

- Leads, checklist steps and tries kept as three lists: three sets of ids and rules for what blocks a close.
- Leads moved out of the findings ledger: a lead is the identity a later finding is compared with.
- What a hand-back owes, such as a decision on a draft, made facets: these bind from the write that raises them,
  before a pass could open a facet.
- The hand-back refused while a facet is open: the session would have to answer everything while its context fills up.
- A worker's "does not apply" taken at its word, in some modes or when nobody answers: the list would again be the
  worker's.
- The planner's rulings undone when it is switched off: a ruling is an act that was taken. The operator can reopen it.
- Checklists read from `content/` at each use: nothing could say later what was open when a row closed.
- Every step opened and the unfit ones ruled out by hand: a condition on the step leaves them out first.

## Consequences

Checklists are data in `content/`. The coordinator opens their steps on the rows they fit and withdraws an unanswered
step whose declaration or condition is gone.

Several stages on one facet with nothing to show wake the planner. As many stages of a row without any progress hold
the row for the operator.

`docs/architecture/stages.md` tells how open facets become a row's next stage.
