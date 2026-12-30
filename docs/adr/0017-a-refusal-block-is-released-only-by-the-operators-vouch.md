---
status: accepted
---

# A refusal's block is released only by the operator's vouch

A model or its provider may refuse a piece of work for reasons of safety. Asking the same family of models again would
be shopping for an answer. Dropping the work would lose it without a trace.

## Decision

When a handler's model refuses, its family is blocked for that row, and the harness runs the refused stage again in a
fresh session on the next family of the role's chain. A refusal the worker itself reports in its hand-back counts the
same.

Each family is asked once for the row. When refusals alone have used up the chain, the `blocked` gate asks the
operator. His approval is a *vouch*: the blocks of that row are released and the stage starts again from the head of
the chain, with his note. A new refusal blocks again. His denial sets the row aside.

## Considered options

- The block is final and the operator does the work by hand: a chain of one family would end at every refusal.
- The harness asks the refusing family again: that is the shopping this record rules out.
- A refusal the worker reports counts as work done: the piece of work would be lost with no record.
- One pass down the chain, then the vouch: chosen.

## Consequences

A handler's family is asked again for a row it refused only by a recorded decision of the operator. Until the stage
has run again, the row says so.

The blocks are the handler's. A helper and a scout walk their own chains and do not read them.
