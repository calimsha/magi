---
status: accepted
---

# A run ends on its goals or on the operator's finish

A run whose rows are all closed has not necessarily done what the client asked. A row may be closed because it was set
aside. And a run whose goal is reached need not work every row left.

## Decision

**The ledger holds the goals.** A *result* goal is a thing to show, such as an access gained. A *coverage* goal is
read from the rows: none is open, and each that takes work is covered or was set aside by the operator or by the rules
of admission. The planner states the goals of the brief, and goals of its own from what the run finds, each on a record
and three open at most. The kind of work gives its own where the ledger has none of the same kind, so that a pentest
whose brief asks for one result still works every target. The operator can add, change and withdraw any. Outside `ctf`,
a goal the planner or the coordinator states counts once the operator confirms it.

**A result is met by records.** The planner declares it met by naming the achieved results, of one row or of several,
that together show it. The ledger must hold each as achieved, and since the operator last reopened the goal. That they
show the whole goal is the planner's judgement, which the operator can read and undo by reopening it. He can also
declare it on his own word. Under `roe.depth: recon` no handler runs. The planner then names the records that answer a
goal, and the operator's approval of the checkpoint declares it met.

**A run closes out in two cases only**: every goal in force is met, or the operator says `finish`. A goal the planner
stated from a find counts here only once the operator confirmed it himself, in `ctf` too. The states of the
rows end no run. A run started for one row never closes out.

**The run has a phase, and the phase says what may start.** While *working*, the phase holds nothing back. Once the
goals are met the run is *settling*: it starts only what is owed, such as reviews, revisions of drafts and the
cleanup. After `finish` it is *finishing*: the sessions in flight hand back and nothing new starts for a row.

**A stop is not a finish.** A stop ends the run and decides nothing about the engagement.

**A run that can start nothing and has not reached its goals asks.** The `standstill` ask names the unmet goals and
why each open row is not worked, and offers `finish`, `stop` or, once the operator has changed something that held it,
`go on`. An unattended run ends `paused` there. When the operator acts on a row or a goal instead, the ask closes by
itself.

## Considered options

- The run ends when its rows have finished: a row set aside or held would end it with a goal unmet.
- The brief's goals in place of the kind of work's: a run told of one result would close out with hosts nobody worked.
- The handler names the goal on the attempt that shows it: a goal over several rows is seen by none of their handlers.
- The coverage goal declared met: a reopened row would leave the declaration wrong.
- The planner may reword a goal: a withdrawal and a new goal do the same with less.
- The planner may finish: it can propose the command as a card.
- The standstill as a state of the run: it would need its own place on every page. An ask has one.
- A finish that waits for gates and held rows: the finish is the operator's answer to them.
- Cleanup on every engagement: the target owner's file says whether the harness removes what is left or lists it.

## Consequences

An unattended run whose result nobody declared met does not end `done`, unless the operator said `finish`.

A finish given with no run live is carried out by the next run, which then contacts no target.

A run that admits by its inventory asks its checkpoint first (ADR-0038).

`docs/architecture/run.md` tells the phases and the ends of a run.
