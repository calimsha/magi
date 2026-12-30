---
status: proposed
---

# A repository surface's facets are its denominator

This design is not built. A session on a repository can call a surface clean, and nothing says how much of the surface
it looked at. A host has its checklists (ADR-0029). A repository has only what the census of its entry points counted,
which is shown on the row and blocks nothing.

## Decision

**The handler writes the list first.** Before it audits a surface it opens a facet for each entry point, sink and
question it found in the code, at most forty. What does not fit is offered to the planner as a further surface.

**A facet is closed by an answer.** That is a try, a finding, a structural dead end or a new outcome, `cleared`:
audited and found enforced. A `cleared` names the file and line that enforce it, which the harness looks up, and it is
not counted as a try. A facet reopens when its finding is rejected or its dead end refuted.

**The verdict `clean` needs the list.** The list must hold a facet and leave none open. A surface that stops with
facets open closes as out of budget, and the documents name them. The code checks that the list is answered, and the
reviewer whether it is the whole surface.

A handler may withdraw a facet it opened, with a reason. One the census opened can only be closed.

## Open points

Three points await the operator's word.

- Whether a row whose facets are all `cleared` still has work to do.
- How the entry points the census counted and could not seed are kept in sight, so that no `clean` hides them.
- How a facet is found by its name. Two files that differ only in case are two facets, so a name that fits several
  would be refused.

## Considered options

- The harness counts the sinks itself, by patterns for each class and stack: a great many patterns, and their noise.
- The coordinator or the planner deals out the facets one by one: what the handler learned is lost.
- A try refused unless its facet was opened before: one more refusal for an honest session.
- A ceiling of tries that grows with the list: the list would set its own limit.
- A verdict of its own for a surface answered in part: every reader of verdicts would change.
- `cleared` on a host's row: there is no source to check it against.
- A dead end that closes its facet only once confirmed: more sessions per surface.

## Consequences

The build touches the tools for attempts and hand-backs, the census, the lenses, the verdict review and the texts of
the handler, the reviewer and the code-audit skill.
