---
status: accepted
---

# A lead is a claim that owes its proof

Something may point at a flaw without showing it: a finding of an earlier engagement, a signal a session met on the
way, the planner's reading of a record, a word from the operator. Kept as prose, such a claim is forgotten. Kept as a
finding, it would tell the client something this run never saw.

## Decision

**A lead is a row of the findings ledger in a state of its own, `lead`.** Nothing that lists or counts findings holds
it, and no reviewer judges it.

**An import carries the claim and nothing that proves it.** `magi findings import` takes the accepted findings of
another engagement that name a root cause or a fix site, with their title, severity, root cause, fix site,
preconditions and asset. It takes no draft, proof or evidence, and it leaves out a finding whose text reads as a
secret or names an evidence file.

**This run's proof makes it a finding.** The first draft on the same host with the lead's root cause or fix site takes
the lead's id, once it brings a proof this run checked. The rating, the evidence and the fix site are then the new
draft's. A finding of another flaw can also answer the lead by naming it, and keeps an id of its own.

**A lead is owed.** It is a facet of its row (ADR-0029): while it is open, the row carries no verdict and does not
close as covered. It is answered by a proof, by a try that achieved it, by tries that are used up, by a dead end that
names it or by a ruling. On a host it is worked on a row of its own (ADR-0055).

## Considered options

- The claims pasted as a steer: nothing would tie a later finding to the claim it answers.
- An import as accepted findings: the report would state what this run never observed.
- An import as findings to review: a reviewer would be given rows with no draft.
- A list of leads apart from the findings: one flaw would have two rows and two ids.
- The old draft or the old evidence carried along: it names files this pod does not have, may hold a secret, and
  proves what the other target answered then.
- A proof the harness could not check accepted: the lead would become a finding on a worker's word.
- The lead's fix site kept on the finding: it speaks of another checkout.
- An import that reopens closed rows: the operator chooses that.

## Consequences

A reader of the findings ledger asks for the findings or for the leads.

A lead whose asset no row goes by is not imported. The scope is declared first, and an import can be repeated.

What no session proved stays a lead. The documents list it under "Not tested", and the debrief lists what still owes
an answer. A lead tried without success does not say whether the flaw was fixed or the try fell short.
