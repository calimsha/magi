---
status: accepted
---

# The operator's prose lines are typed `journal` events and typed events' rendered lines, not an appended `note` blob

The operator reads what happened as lines of prose. If those lines were the only record, the code would search their
words for facts.

## Decision

A line has one of two sources. Where a typed event already carries the fact, such as a gate's decision, the line is
rendered from that event. Otherwise the author records a `journal` event, which has a category, a text and optionally
the target it is about. A journal event changes no state.

The lines of the operator's notes are rendered in the write that records their event and kept in a projection
(ADR-0034). Readers take them from there. The console's timeline keeps only positions and renders its lines when it is
read.

## Considered options

- One text that grows, with the lines the code looks for given a type: every new reader would invent one more phrase
  to look for.
- A section of the ledger's state for the lines: each kind of event with a line would change that section, for text
  that no rule reads.
- Lines rendered at each read: every reader would go through the log.
- Lines rendered from events in the write: chosen.

## Consequences

Whoever adds a line first looks for the typed event that already says it, and records a journal entry only when there
is none.

`docs/architecture/ledger.md` tells the categories and the readers of the notes.
