---
status: accepted
---

# A host is one row, its leads have rows of their own, and what was found decides the order

A host owes two sorts of work. Some is asked of every host: its ports, its products, the inputs of its web pages. The
rest comes from something seen on this one, such as a parameter that answered oddly. The first is known beforehand,
and the second only once someone has looked.

## Decision

**A host that is worked is one coverage row**, and the row holds each declared step about the host once. Other kinds
of test on the host are stages of that row, not rows. A repository is the other way round: it is cut into audit
surfaces, and they hold its work. In a kind of work without them, such as a flag hunt, its own row does.

**Each lead of a host that is a target is worked on a row of its own**, below the host's. The coordinator opens it at
a next pass, also while the host's own handler runs. It waits while the host still waits for its scout, and none is
opened under a row the operator holds or set aside. The host reads as covered once its row and the rows of its leads
are closed.

**What a row does next decides its turn.** A row nobody has worked goes before any lead. Past that first stage the kind
of work gives the order. By default the recon and the first foothold come first, then the leads, then the other declared
steps, and last a deeper look at what stayed silent. A flag hunt and a red team put leads before these steps. The order holds across hosts and is a priority only: a free place always
takes the next row. A row that a model's refusal has stalled goes last.

## Considered options

- One row per class of test: the cut is made before anything is seen, and each row holds its own copy of the host's
  steps.
- A named piece of work, such as a chain, as a row beside the host's: a row with rows below it takes no work, and the
  host's own steps would lie idle.
- One handler per host for everything: the leads of a large application would follow one another for many sessions.
- One row for all leads of a host: unrelated claims would share one ceiling, one context and one account.
- A lead's row opened only between two stages of the host's: the lead would wait beside free places.
- Lead rows always before host rows, or after them: the first leaves the hosts of a wide scope unseen, the second
  holds a strong lead behind every deeper look.
- A table that turns facts into steps: what a banner means here takes judgement. A lead records that judgement.

## Consequences

Each row has its own ceiling of tries, and none counts them over the whole host.

The session that recorded a lead and the lead's own session may look at the same thing. When both prove it, the second
record is filed under the first if it names the same flaw (ADR-0016). Otherwise a review can fold it in.

`budgets.max_handlers_per_host` bounds how many rows of one host run together.
