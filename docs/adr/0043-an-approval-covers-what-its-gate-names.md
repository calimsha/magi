---
status: accepted
---

# An approval covers what its gate names

A gate describes its step in a sentence a worker wrote. If a guard decided by that sentence, a reworded step would
escape a denial, and an approval would cover whatever its words happened to match.

## Decision

**A gate names its subject.** A worker's request names what the step touches as typed facts: a fixture, a cleanup
item, a CVE's build, the path or tool of a burst, a credential. A guard that later meets the step reads such facts and
not the sentence. A request may name nothing. It is then recorded, and for a guard its approval covers no more than the kind of
step it was asked for: a change or a deletion that a command shows, until the stage ends (ADR-0074).

**One action is one request.** A request may name several fixtures, or join a burst, a build, an endpoint and an
object. The gate is decided as a whole, by the strictest of the rulings on the kinds it holds: a denial before a wait
for the operator, and that before an approval.

**An approval has terms.** The approval of a worker's own step ends with the stage that asked for it. Some approvals
outlive it: that of a burst or a build stands, for example, and that of a cleanup removal lasts until its item is
resolved. The operator's last word on such a fact wins over the policy's, and he turns it with a later decision.

**An ask offers options.** A gate that puts a question to the operator may list its answers, each with what it does
and the status it records, approved or denied. `approve` and `deny` pick the option of that status when there is
exactly one, and `answer` picks any. A handler that hands back blocked says whether it lacks an access, needs a choice
between options it lists, waits for something another row holds, or has nothing more to do. The last two open no gate.

**A running session reads the scope and the rules at each call.** A narrowing therefore binds its next call, and the
session is told once what changed.

## Considered options

- The gate identified by its subject instead of its step: every reader of the gate history would change and no
  property would be gained, since a guard reads the subject already (ADR-0013).
- A request with no subject refused: many changes fit none of these forms.
- An unspent decision handed to the next stage: it would reach a stage that never asked.
- A burst's or a build's approval that ends with its stage or after one use: the operator decided about the thing, not
  about one use of it, and can turn his decision.
- A build's approval tied to the digest of its files: it would ask again at each rewrite of an exploit. That the files
  can change under an approval is a stated limit.
- A guard that honours an approval only once the session was told of it: it would refuse a call the operator had
  approved.
- Sessions drained when the scope narrows: the coordinator would have to know which sessions a change touches, and the
  time between the edit and the drain stays open.

## Consequences

A narrowing binds calls, not work under way: a job or a terminal session already running goes on sending.

`docs/architecture/gates.md` tells the kinds, their facts and the life of a gate.
