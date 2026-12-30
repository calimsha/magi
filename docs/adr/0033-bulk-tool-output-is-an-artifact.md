---
status: accepted
---

# Bulk tool output is an artifact: the ledger keeps what the rules select and where it is

Some tools answer with a corpus: every readable file on every share, every object and access right of a domain, every
archived URL of a name. Recorded whole, it would make the ledger grow with the target's size. Cut to a few fields, it
loses what a later step needs, such as the groups of an account whose password turns up next week.

## Decision

**The file is kept whole, outside the ledger.** The harness copies it into the engagement directory, compressed and
readable by the operator alone, and the ledger records it by its content hash. This is an *artifact*.

**Rules of the harness select what drives the work.** They read the artifact and record observations, each with a
pointer to its place in the file. The selection is recorded as events, so a replay never needs the file. The
artifact's record says which version of the rules read it.

**The rest is reached by a query.** Handlers and scouts search an artifact with `artifact_query`, page by page, and
the operator on the web page. A result about a host outside the scope is not returned; any other is shown as the tool
printed it, a secret in it included. The planner has no such query. A BloodHound collection is the
exception: a worker loads the pod's copy into the pod's BloodHound and asks there.

A format of modest size stays parsed (ADR-0011).

## Considered options

- Everything in the ledger: replay and every reader would pay for objects nobody asks about.
- The rest dropped: what a later step needs is gone.
- The worker chooses what to keep: a misled worker would decide what the ledger sees.
- The selection computed when read: a gate or a finding would rest on an observation that changes with the rules.
- The harness reads the pod's BloodHound: a worker can change what that holds. The harness reads its own copy.
- One BloodHound per engagement outside the pod: the operator chose the pod's own.

## Consequences

A new source of bulk output comes with its selection rules, and with its query unless an engine in the pod answers.

Better rules do not run over the artifacts already held. A file is selected again when it is ingested again.

A file over 256 MiB is neither copied nor selected. The journal says so, and the worker is told to split the run.

`docs/architecture/worker-tools.md` tells the kinds, what each selects and what each query takes.
