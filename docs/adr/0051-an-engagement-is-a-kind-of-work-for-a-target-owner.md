---
status: accepted
---

# An engagement is a kind of work for a target owner

What an engagement is for and whose target it runs on vary apart. A pentest can be a client's or a lab's, and a client
can ask for a pentest or a code audit. One file for each combination would copy the safety values from file to file,
and a copy left behind would loosen a gate that nobody compares.

## Decision

An engagement names two things, both required. The *kind of work* says what it is for: a flag hunt, a pentest, an
external surface, a red team, a code audit, OSINT or a bug bounty. The *target owner* says whose the target is: a
client's, a bug bounty program's, a lab's or the operator's own.

**Each has a file, and no safety key stands in both.** The owner's file holds the gate policy, the modes, the secret
gate, the treatment of unknown hosts and the scan rates. The work's file holds the goals, the checklists, the
documents, the order of a row's steps and what the pod needs. Each file refuses a key it does not know, so a safety
key written in a work's file is an error.

**The work still bears on what may run.** It names its contact with the target: `remote`, `local` or `none`. Under
`none`, as in OSINT, state changes, the use of credentials or test accounts and destructive steps are denied whoever
owns the target. The work can also name how hosts become targets (ADR-0031) and how far the run goes (ADR-0061). Under
`none` no command is checked for its destination, since every host is a source and the subject itself is not to be
contacted.

**The pair is fixed.** `magi new` writes it to `engagement.yaml` and the ledger records it. From then on it is read
from the ledger, and another value in the file changes nothing. Another pair is a new engagement.

## Considered options

- One file per type of engagement: each new combination copies a whole file, its safety values included.
- One file per pair: a change of one owner's rule would edit as many files as there are kinds of work.
- A further owner for the instances a code audit starts itself: the owner would then say where a target runs and no
  longer whose it is.
- What a phase of the run may start, written in the work's file: it is a guard on every engagement, so it stays in
  code (ADR-0041).
- Two lists with a file each: chosen.

## Consequences

A new kind of work that needs only existing steps is a file and one more value in the list.

Only how far the run goes can be set for one pair, in the work's file by target owner. Any other behaviour wanted for
one pair has no home. That is a stated limit.

A pair can be refused in one mode: an external surface admits its targets from an inventory, which the lab's `ctf`
mode cannot do.
