---
status: accepted
---

# A row's next stage has a default the planner may change, and a session outlives its stage

When a handler hands back, it usually names what its row should do next. The planner sees more than the handler. If
every stage waited for the planner to write it, the handler's own knowledge would be thrown away.

## Decision

**There is always a default.** It is the stage the hand-back named or else the first stage the row owes by its kind of
work's order (ADR-0052). The planner may keep it or replace it, and amend it when a hand-back named it. When it says
nothing in time, the default runs. ADR-0062 says which defaults wait for the planner. An answer names the default it
answers and is refused when that default has changed.

**The planner takes one turn for all that happened since its last.** A closed table says which records wake it, each
with its cause. A gate or a new access wakes it only when something its plan rests on has changed. While a session is in
flight, a record that nothing waits for opens its turn ten seconds after the last one ended at the earliest. A record of
its own wakes nothing.

**A session can work several stages.** A hand-back ends a stage, not the session. The next start of the row resumes
the session unless there is none to resume, it was retired, it cannot be continued, it ran on another binding or its
context is too full. The start records which of these it was.

**A session that fills its context is wound up, not cut.** At its *context line*, the lowest of a few bounds that the
settings draw below the model's window, it gets one last turn to hand back. Only a session that passes the ceiling
above that line within one batch of calls is cut at once.

**A first message holds what a session must not miss**: its stage, the rules of engagement, the goals, the denied
steps, the standing orders and what it owes. It names the sections it leaves out, and the session reads them by name.

## Considered options

- Every stage written by the planner: a call and its delay per stage, and what the handler learned is lost.
- A turn for each record as it comes: most turns start within seconds of the one before and each spends its calls anew.
- A longer pause between two turns: few more turns are spared, and a steer for a stage just begun comes later.
- An amended stage recorded as the planner's: it is still the handler's stage, with a note.
- Resumed sessions exempt from the limits on a row's attempts: most stages would then meet no limit.
- A steer that expires by the clock or is tied to one session: a steer is guidance for a stage and ends with it.
- The whole state of the row in every first message: the session can read the rest when it needs it.
- Silence taken as consent to a waiver: what waits for a ruling goes on waiting.

## Consequences

A stage card the operator approves after its default has moved on puts his stage over the newer default. That is a
stated limit.

`docs/architecture/stages.md` tells the order of stages, `docs/architecture/sessions.md` the resume rule and the
context line.
