---
status: accepted
---

# A session line is checked from tracked keys when the keys are simple, and read back from the pane when they are not

In a terminal session a worker sends keys, not a command. The line that will run is known for certain only to the
shell's own line editor. It must be checked before the key that runs it.

## Decision

MAGI follows the line in two ways.

**Tracked.** While the keys are ones on which bash and zsh agree, such as Backspace, Ctrl-U and printable ASCII that
recalls no earlier line, MAGI builds the line from the keys. It checks the whole line before it sends the key that
would run it. The keys of a line typed over several calls are then already in the shell.

**Read back.** Any other key, such as Tab, a cursor key or a non-ASCII character, makes the line unknown. So does a
pane this run did not open. MAGI then types the keys without the Enter, reads the line the shell shows and checks
that. A control key that might run the line waits for the same check as the Enter.

When the line cannot be read with certainty, the Enter is refused. A line that would recall an earlier one with `!` is
refused as well, since the shell would replace it with text nobody checked.

## Considered options

- The pane read at every Enter: nothing is refused before it is typed, each line costs a wait, and a prompt or a
  suggestion shown by the shell can distort the reading.
- The keys alone: MAGI would model an editor that bash and zsh implement differently, and its line could differ from
  the one that runs.
- Both, with the tracked keys kept to those the shells agree on: chosen.

## Consequences

These limits hold:

- A zsh line wider than the pane that had to be read back is refused, because zsh does not mark where a row was
  wrapped. A bash line is joined.
- A key the worker rebound in the shell is not noticed.

A key joins the tracked ones only after it was compared on a real bash and a real zsh.

`docs/architecture/scope.md` tells the reading in full.
