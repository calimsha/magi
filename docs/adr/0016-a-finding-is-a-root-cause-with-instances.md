---
status: accepted
---

# A finding is one root cause on one host, with numbered instances

One missing check may show on thirty pages. Thirty findings would bury the report, and each would be reviewed as if it
stood alone. Yet the report must still tell another host from another page of the same one.

## Decision

**A finding is a root cause on one host or repository.** Its author declares the root cause, and the *fix site* where
the patch lands when there is one, as `path:function`. A later draft on that host with the same root cause, or at a
fix site the finding already holds, is filed under the finding.

**Below it stand two kinds of record.** An *instance* (`F-n.1`) is the flaw at another fix site, in a draft that names
none or, for a finding in a repository, on a host that runs the code. An *entry point* (`F-n.e1`) is one more way in
to the same place, a page or a route with its own proof. Thirty pages behind one missing check are one finding with
entry points.

**Each draft is reviewed for itself.** The reviewer can fold a draft into another finding of the same host with
`duplicate_of`, or *detach* an instance or entry point that does not belong. The finding's severity is the highest
among its own draft and the records it holds.

**A fix site in a repository is checked.** On a row with a repository the tool that records a finding reads the source
in the pod. It refuses a fix site the source does not hold. It also refuses a quoted block that names its file and
lines and differs from them.

## Considered options

- One finding per draft or per endpoint: the report repeats one flaw, and each review judges it alone.
- Merging left to the reviewer: each duplicate would cost a review first.
- Every later draft an instance: the report could not tell another host from another page.
- A detached instance taking its entry points along: each has a verdict of its own, and all would come back as
  findings.
- Fix sites compared as written: a `./` or another case would split one flaw.
- Fix sites taken on the author's word: one that names no code groups nothing.
- A parser per language to find the function: one more to keep for each language. A definition is read from the text.
- The source read as committed: a source tree in the pod need not be a git checkout.

## Consequences

Metrics and reports count findings. The operator can render a report with one entry per occurrence instead.

A wrong root cause makes a finding too many, which the reviewer can merge. A wrong merge makes a record the reviewer
can detach. A detached draft is reviewed again as a finding of its own and is not filed there again by itself.

A flaw whose patch lands in no function, such as a setting, names no fix site and groups by its root cause.

`docs/architecture/reviews.md` tells how drafts are filed and reviewed.
