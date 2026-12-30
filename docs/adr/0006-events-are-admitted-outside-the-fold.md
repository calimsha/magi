---
status: accepted
---

# Events are admitted outside the fold, and the fold never refuses

The ledger's state is what folding its log gives. Rules about what may be recorded change with the code, while a
recorded log does not. If a rule sat in the fold, a later version could no longer replay a log an earlier one wrote.

## Decision

**Admission comes first.** An event reaches the ledger through the store alone, which admits it before it folds it.
Admission puts the event in its recorded shape, checks who may record it and applies the rules of its kind. What the
store decides there, such as the number of a finding or the verdict of a close, is stamped on the event.

**The fold never refuses.** It reads the event, its time and the state, and changes only the sections and rows its
kind declares. It passes over what it cannot use, such as a row that is not there.

**A replay runs folds alone**, with no rule and no check of the writer. It still parses each event as MAGI describes
it today, so a field made stricter can refuse an old event.

**One write is one transaction.** When one of its events is refused, none is recorded.

**A ledger below the floor is refused at open.** The versions of the events and of the tables each have a floor, at or
below the version MAGI writes. A shape older than the floor is read by no code.

## Considered options

- Rules inside the fold: a replay would refuse an event recorded under an older rule.
- Rules in the workers' tools alone: the coordinator and the operator's commands write too, and a check outside the
  write cannot see what the earlier events of the same write changed.
- Every old payload converted forward for good: each changed shape would stay in the code.
- Rules in hooks beside the fold, and a floor for old ledgers: chosen.

## Consequences

A rule added to admission binds new events only. A changed fold rule must be stamped on the event, or old events would
fold differently.

An engagement whose ledger lies below the floor keeps its files. Its ledger opens only with a version of MAGI whose
floor is low enough and which knows its tables.

`magi state verify` replays the log and compares the result with what is stored.

ADR-0047 says who may write what. `docs/architecture/ledger.md` tells the steps of admission and the versions.
