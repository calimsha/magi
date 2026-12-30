---
status: accepted
---

# A gated step on a high or critical path waits for the operator in an unattended run

In mode `auto` nobody is there to answer a gate, so the policy denies most of what a client's file leaves to the
operator. The step that would show what a critical flaw gives is then denied too, and the flaw with the most at stake
is the one the report cannot show.

## Decision

A handler that asks for a gate may name the lead or finding its step serves. When the policy would deny the gate only
because nobody is there to answer, and that lead or finding belongs to the handler's row and is rated high or critical
in the ledger, the gate waits for the operator instead. The run works its other rows meanwhile.

The rule approves nothing, and it lifts no other denial. What the owner's file denies stays denied, and so does a step
out of scope.

The rating is read from the ledger at each pass, never from the request. When a review lowers it or rejects the
finding, the gate is denied after all.

## Considered options

- The worker states the severity in its request: any handler could keep any gate by calling its step critical.
- The step approved: it is the one with the most at stake on the client's systems.
- The whole run paused at the gate: one row would stop all others.
- The step asked as a free question to the operator: the decision would then not do what the kind of the gate does,
  such as recording an approved removal.

## Consequences

An unattended run can end `paused` with such a gate open while a goal is still unmet. The next run takes up the
decision. Once the goals are met, or the operator finishes the engagement, the run closes out without waiting for it.

A draft is rated by its author until it is reviewed. A handler that rates its own draft high keeps its gates waiting
until then, which costs a pause and approves nothing.

`docs/architecture/gates.md` tells the order of the policy's rules.
