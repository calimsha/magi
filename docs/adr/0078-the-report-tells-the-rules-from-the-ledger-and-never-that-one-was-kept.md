---
status: accepted
---

# The report tells the rules from the ledger, and never that one was kept

A client sets limits and wants to read in the report what became of them. A model that broke a limit can write that all were
kept, and nothing in the document shows the difference. MAGI enforces some of these rules, counts a few and has given others
to its sessions in words alone.

## Decision

**The section on the rules is rendered.** It stands in the client's technical report, which is a view of the ledger
(ADR-0024), and no session writes a sentence of it. The reporter is told to state no rule, and a reviewer sends back a text
that says one was kept.

**Each rule is told in one of three ways**: what MAGI enforced, with what it refused or asked; what it counted, with what the
count does not see; or that the rule was given in words alone and no record of it exists. The section does not say that a rule
was kept. What the harness cannot tell from a command is no refusal, so an absence of refusals shows nothing.

**A refusal under a rule is an event**, the first time a rule stops a call of a session. It holds the rule and, for a refused
kind of step, the kind, both from fixed lists. The call is refused already, so the write delays nothing that runs.

**The text is the operator's or the harness's own.** A line prints a setting, and the list of what was given in words alone is
`roe.prohibited` as it was written. The step of a gate and the names in a login are left out, since a session wrote them. The
product is not named: the text calls it the testing system.

**The gateway's numbers come from its files** as close-out begins. They are the one part that is not in the ledger, and the
section says where that record has gaps.

## Considered options

- The reporter states the rules and a reviewer checks them: both are models, and neither has a record to check against.
- No number of refusals: the report could say what MAGI refuses and not that it had to. That a session tried is what the
  client has to know.
- An event for each refused call: a session that repeats a command would look like many, and the ledger would grow with it.
- The refused command in the event: it can hold a secret or an internal name, and the report prints neither.
- The refusals counted from the text of the tools' results: a session could write the same words, and the wording of a refusal changes.
- A sentence such as "no breach was found": a client reads it as the claim that the rule was kept.
- The sentences of the brief that became standing orders among those given in words alone: many are hints for the work or the
  operator's own remarks, which are not the client's to read.
- The same section appended to the documents that a session writes: a reviewer would judge a text that ships with another.

## Consequences

The number is of sessions and not of attempts. `roe.prohibited` is quoted to the client, so the operator writes it for
him to read; a ban that stands in a standing order alone does not reach him.
Every rule that gets a setting of its own needs a line here, or the client reads nothing of it.
