---
status: accepted
---

# A session is told through one read, and a decision is its gate's own state

A running handler session must learn of the operator's steers, a reviewer's feedback, the end of the run, what other
rows of its host found and the decisions of its gates. These can reach it by its first prompt, by a tool result or by
an interrupt. If each carrier kept its own account of what it had delivered, a message could be lost between two of
them.

## Decision

**One read makes every message and decision a handler's session is told.** Every carrier makes that read. A change of
the scope or the rules is told apart, by the call it first binds (ADR-0043). The ledger keeps a *cursor* per session,
the position up to which its items have reached it, and moves it only after a prompt was taken or a tool result was
returned. A text that did not reach the session moves nothing, so the next read tells it again.

**The fold writes who an item is for** when it records the item: one session, one row's sessions, a row and the rows
made from it, or every row. Whether an item still stands is judged at the read. A steer of the planner's is guidance
for the stage it was written in. It lapses with that stage, or when no planner directs any more. A steer of the
operator's stands until it is read.

**A decision is no message.** It is the state of its gate. Where a session has to be told, the gate stays decided
until a session's read names the decision, and that write ends the gate. An approval that ends with its stage
(ADR-0043) can lapse before. While the run is stopped, finishing, outside its rules-of-engagement window or over its
spend, the read shows no decision. It stays with its gate and is told after the hold.

**The call that asked waits a little.** A handler's call that opens a gate for its own row waits up to
ten seconds for the decision and otherwise answers `parked`. The pass alone applies the gate
policy, never the call.

**The sessions a run starts for a row, and the planner's turns, pass one admission**. One table says which hold
refuses which kind of start. The sessions that write the documents at close-out do not pass it.

## Considered options

- A receipt per delivery: a decision would have two states to read, the gate's and the receipt's.
- A decision as an item under the cursor: a hold that withheld it would let the cursor pass over it.
- Every steer addressed to one session: it would miss whenever a new session starts first.
- An expiry by the clock: nothing in the work follows a clock. What a record lives for is the stage.
- Repeated intel filtered out: that needs one more table, and reading a fact twice does no harm.
- The gate closed before a read told it: a decision nobody read would be gone.

## Consequences

Delivery is at least once, so a session may read a decision twice. That is harmless because its guards read the gate
and not the text.

A decided gate that no session reads keeps its row from being closed by the pass. A close of the row ends the gate.

`docs/architecture/sessions.md` tells the steers and carriers, `docs/architecture/gates.md` how a gate ends.
