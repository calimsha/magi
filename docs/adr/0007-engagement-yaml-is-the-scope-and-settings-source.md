---
status: accepted
---

# `engagement.yaml` is the source of an engagement's scope and settings; the ledger records them and never authors them

The operator edits an engagement's scope and settings by hand, in a file. A running session needs them at one agreed
state, and the engagement's history must be able to say what was in force at any moment.

## Decision

The scope entries and the settings of an engagement are written in `engagement.yaml`. The ledger records as events the
scope and the settings in force, which are the file's with the defaults of its kind of work, its target owner and the
harness. The workers' calls decide by that record.

Every change MAGI makes to the file goes through one function. Under a lock it checks the changed document, records
what changed and only then replaces the file. If either of the first two fails, nothing changes. An edit by hand is
recorded by the running coordinator at its next pass, or at the start of the next run, unless a command that writes
the file records it before. A running coordinator does not take a file that is invalid, and what was in force stays.
No new run starts on such a file.

The kind of work and the target owner are different: they are read from the ledger alone (ADR-0051).

## Considered options

- The ledger as the source and the file a copy of it: the file the operator edits would no longer be what is in force.
- Two stores with nothing between them: a hand edit and the ledger could disagree, and no replay could tell what held.
- The file as the source, recorded under one lock: chosen.

## Consequences

A hand edit binds the workers only once it is recorded.

One scope decision has the ledger as its home: a standing rule on a host, such as a denial. The scope check reads the
rules beside the entries. When the operator's rule implies an entry, that entry is written to the file in the same
step.

`docs/architecture/engagement-directory.md` tells the file and `docs/architecture/scope.md` the rules.
