---
status: accepted
---

# A proof states what it shows

A proof can be genuine and still show little: that an address answered, or that a request was accepted, and not that
the flaw gave anything. A report that treats these alike claims more than the evidence holds.

## Decision

**A checked proof has a grade.** `reached` says the endpoint answered, `accepted` that it took the request, `effect`
that the output shows what the flaw gives. The worker states the grade, and it is `reached` when he states none.

**An effect needs a control.** The worker names an earlier job whose output lacks what the proof's output shows: the
read before the change, or the same request without the flaw. The harness checks both outputs and records `accepted`
instead when the control does not hold.

**A reviewer who accepts the draft checks the claim.** He reads the cited output against the grade and the sentence
the worker wrote about it, and can lower the grade but not raise it.

**An evidence file counts as a command left it.** The harness notes the files under `evidence/` that a job wrote. A
file no job wrote, one the worker wrote by hand and one that changed since are not a checked proof.

**The grade decides no severity.** A finding whose effect nothing showed keeps its rating, and the documents rendered
from the ledger list it apart. Only a selection the operator renders with a lowest grade leaves it out.

## Considered options

- `checked` as the only mark, the rest left to the reviewer: the report could not tell an answer from an effect.
- A high finding refused without an `effect`: a real flaw would be lost where its effect cannot be shown or may not
  be. The operator rejected it.
- Totals of the demonstrated findings alone: the client would read that little was found.
- The harness decides between `reached` and `accepted`: it would have to understand every application's answers.
- Requests and responses captured in a structure of their own: a rule on what the command prints gives as much.
- A separate session for the claim check: the draft's reviewer already has the draft and its proof before him.

## Consequences

A worker who sums up a test in a file he writes and cites that file has no checked proof. He cites the job, or has the
command write the file.

A new job or file cited as proof is checked and reviewed afresh.

`docs/architecture/worker-tools.md` tells the check, `docs/architecture/reviews.md` the claim check.
