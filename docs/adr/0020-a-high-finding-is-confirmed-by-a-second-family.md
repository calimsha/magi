---
status: accepted
---

# A finding accepted at high or critical is confirmed by a reviewer of a second family

The findings that weigh most in a report rest on one reviewer's verdict. Models of one *family*, those of one maker,
share their blind spots, so a second opinion from the same family mostly repeats the first.

## Decision

A finding whose own draft is accepted at high or critical owes a *confirmation*: a second review by a model that
shares no family with the draft's authors nor with a reviewer whose accept the finding's rating rests on. It comes from
the `confirmer` chain when one is configured, else from the reviewers' chain.

A confirmation can keep the rating, lower it or, while the finding has a round of revision left, send the draft back.
It never raises a rating.

With no reviewer left outside those families, the finding stays accepted on its first review and is marked
`unconfirmed` for the reporter. No gate opens.

Each review of a draft also argues against it before it accepts: what the vendor would answer, what the default
configuration does, and what the evidence shows rather than the worst case.

## Considered options

- A stage that tries to refute each finding before its review: one more stage per finding, with the reviewer's own
  skills and blind spots.
- A second review of every finding: it doubles the cost where the rating matters least.
- A second reviewer of the first one's family: it would mostly repeat the verdict.
- A gate when no other family is left: the operator would be asked to waive a rule for a finding already accepted.
- The confirmer's rejection as final: one reviewer would overturn another with no handler between them.
- The next binding of the reviewers' chain as the only confirmer: the order of the chain would choose the second
  opinion.
- One session for all of a row's findings: a finding would be judged under exclusions wider than its own.

## Consequences

A row with accepted high findings costs one more reviewer session, or several: a session confirms five findings at
most.

A changed draft or a changed proof is reviewed again, and confirmed again.

An operator who switches off `coordinator.reviewer_exclude_author_family` gives up the second family as well.

`docs/architecture/reviews.md` tells the rounds.
