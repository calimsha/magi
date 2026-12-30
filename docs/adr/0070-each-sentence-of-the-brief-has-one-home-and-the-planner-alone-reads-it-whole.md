---
status: accepted
---

# Each sentence of the brief has one home, and the planner alone reads it whole

A client's brief mixes rules that code can hold, conduct that only a model can keep to, hints on single hosts, how findings are
rated, what the report has to be and much that no session needs. The goals, the targets and the limits it states stand in
settings and in the ledger as well.

## Decision

**A sentence of the brief goes to one of four places that exist already**, each of which the operator sees and changes as he
changes the rest of it:

- a rule that code holds is its setting (`scope.*`, `roe.*`, `roe.scan.*`), `roe.refused` for a kind of step and
  `roe.scan.headers` for what names the tester among them;
- conduct and a hint on a host are a standing order of the operator's with the source `brief`;
- how findings are rated and what the delivery has to be are lists of sentences, `roe.rating` and `roe.delivery`, read by the
  reviewer and the reporter;
- whose system it is and what the test is for is `roe.about`, two sentences that every session reads.

**A model chooses the sentence, and the words are the brief's.** What no sentence holds is left out. Where it would change what
the run may contact or do, the operator is asked; where it would only tell the sessions something, the journal says it and the run
goes on. An order's text is the sentence, at most with the line it stands under and the host it is about. Such a line is a
heading, or the one that opens the sentence's list or paragraph. An order binds a row only where the sentence or such a line names it.

**What is none of the four stays in `brief.md`, which the planner's session alone reads whole.** A handler asks it; any other
session says in its hand-back what it lacked.

**A pair of a setting and a sentence is applied once, and so is a sentence that is an order.** What the operator takes back is not
set again by a later reading. An order is its sentence and the lines over it that it uses, before the sentence or to name its rows.
When the brief's text changed, one whose sentence no longer stands there whole under these lines is withdrawn at the next start.

**A kind of step the engagement refuses is refused in every mode**, whoever approves and whatever was approved before. The
reading fills `roe.refused` only where a sentence forbids the whole kind.

**The ledger keeps the sentence**, on `setting.set` with the items of a list it brought and on `order.add` with the lines it uses,
and the Settings page marks each sentence of the brief from those records. A sentence that only names a target, a login, a goal or an
endpoint has none, so the reading lists it and its marker keeps it. The page counts these apart, since a model said so.

**While nobody read the brief every session gets it whole**, provided secrets as references. A reading that brings nothing of it is
no reading.

## Considered options

- One digest of the brief for every session: goals, targets and rules stand in it a second time and are old after a change of the
  settings, and a scout reads what concerns the reporter alone.
- A digest for each role: as many texts to keep true, none of which the operator can change without the next reading undoing it.
- The brief itself for every session: a programme's page is tens of thousands of characters in each first message, with its rules
  beside the settings that may say otherwise by now.
- A store of its own for what was read of the brief, with a page: a second place for orders and rules, with its own precedence.
- The model's own wording for an order: shorter, and an instruction under the operator's name that he never wrote.
- An order that ends when a later reading does not name its sentence: two readings of one text differ, so an order would come and
  go with the text unchanged.
- The marker of the reading as the record of which orders were given: the ledger holds the orders, their sentences and who
  withdrew each, so a second list could only disagree.
- A sentence on each record of a target, a login, a goal and an endpoint: four kinds of event would change for a mark on a page.
- A tool that lets every session read the brief: each reads it, at the price of the whole text again.
- A refused kind of step as a denial at its gate alone: an approval given before, or a mode that approves, would let it pass.
- A question to the operator for each misquoted hint: an unattended run stands still for a sentence that changes nothing it may do,
  and that he finds on the page.
- An order that lives while the brief's text holds its words: "do not assume the admin page is on port 8443" holds "the admin page is
  on port 8443".
- An order compared by its sentence and rows alone: the words before the sentence would go on naming what the brief no longer does.
- An order compared by its sentence and every heading over it: a new title of the brief ends them all, and one that the next
  reading leaves out is gone with nobody asked.

## Consequences

What the planner does not choose is known to it alone. A session has no way to notice a sentence it was not given, so the
journal names what was read, and with the page counts the sentences nobody was given. A line reworded ends the orders
that use it, and the reading gives them anew. An order that uses none stays when its sentence moves elsewhere in the brief.

A reworded sentence of `roe.about`, `roe.rating` or `roe.delivery` is added beside the old one, which the operator takes out. An
order about a host that is no row binds every session, which reads the host's name in it.

`docs/security.md` S3, S5, G2, C3 and O4 state the properties and their limits.
