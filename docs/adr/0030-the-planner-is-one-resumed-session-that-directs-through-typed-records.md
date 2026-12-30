---
status: accepted
---

# The planner is one resumed session that reads the ledger and directs through typed records

Handlers each see one row. Someone has to see the whole: which rows matter most, which lead belongs where, what the
operator asked for last week. That reader must not become a second place where the state of the engagement lives.

## Decision

**The planner has one session at a time per engagement**, resumed for each of its turns. A fresh one follows when its
context is full, its binding changes or the operator resets the picture. It directs wherever its role names a binding.
`coordinator.planner_session` can also set it to `shadow`, in which it journals what it would do, or to `off`.

**A directive is a typed record.** The planner can, for example, order the waiting rows, answer the stage a row would
run next, record a lead, steer a session, rule on a facet, state a goal or ask the operator a question. Each passes
the admission every event passes (ADR-0047). Opening an audit surface and withdrawing a goal are control, so the
planner requests them (ADR-0048).

**The settings say which directives take effect**, in `coordinator.planner_directs`. When it is unset, `retire`,
`promote` and `open_surface` do not. In `supervised` mode those that cut a session, change a stage, set a standing
order, open a surface or promote a host are cards the operator approves. A steer needs none.

**A directive starts nothing by itself.** The coordinator still admits each session a directive asks for, within the
caps, the leases and the gates. The planner's order works inside the classes the coordinator ranks by and does not
move a row past the operator's priority.

**It may cut a running session, within bounds.** `interrupt` stops a handler's turn for a steer, `wrap_up` asks it to
hand back, `retire` ends it. It cannot do so to a scout, a helper or a reviewer. It cuts once in a turn of its own, a
session only once, and never the session that follows one it cut.

**What it knows between sessions is in the ledger.** Standing orders are short texts that hold until the operator
lifts them. The operator and the planner each record their own, and a brief shows the ones that bind its row. The
*picture* is the planner's own prose on the engagement, replaced whole and kept in every version.

## Considered options

- The planner's notes in a file: a replay would not restore them, and two authors could overwrite each other.
- A table outside the log: not replayed and not admitted.
- One setting with a ladder of steps instead of a list of directives: each new directive would need a new step.
- A queue that replaces the coordinator's ranking: a model could starve a row or start what the ranking holds back.
- The planner's question holding all starts until it is answered: a misled planner could stop every unattended run.
- The planner's steer recorded as the operator's: an operator's steer keeps a row open, and no word of the planner may
  stand for his.
- One-shot planning calls kept for installations without a session: two planners to keep in step.

## Consequences

While the planner's steers take effect, a handler can put a question to it with `ask_planner`, a bounded number of
times. It is one more way for a target's text to reach the planner.

A misled planner can waste a session, rule out a step that mattered or call a goal met on a handler's record. What it
cannot do is decide a gate, widen the scope or, by default, make a new target.

While the planner directs, a run waits for the turn it owes the planner before it ends or puts its standstill to the
operator, unless he stopped or finished it.

When the planner is switched off, its steers, orders, ranks and queue no longer bind, and a stage it put over a
hand-back's gives way to that one. Any other stage it named still runs. The leads and rulings it recorded stay.
