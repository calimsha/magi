---
status: accepted
---

# A deliverable is a view

A client's report and the operator's own ledger document tell the same findings to two readers. The operator also
changes his mind about what belongs in the report: from which severity, with which strength of proof, one entry per
flaw or one per place it was found. A document written as prose has to be rewritten for each of these, and each
rewrite can get an identifier, a count or a command wrong.

## Decision

A pentest's documents, and those of every kind of work that declares them so, are rendered from the ledger. A
*selection* says which accepted findings a document holds, how they are grouped and whom it is for. Another choice is
another selection of the same ledger.

**Facts come from the ledger.** The counts, the tables, the proof grades and the reproduction steps are read there. A
reproduction is the command of the proof's job as the harness recorded it when the job started. The only prose written
for the document is the *report text*: a description, a business risk and the remediations of each finding, and the
executive summary. A reporter session records it as ledger events.

**Findings are numbered in the document's own order**, those with a demonstrated effect first, then by severity, then
by proof grade. A client reads `V-01` and never a ledger id. The internal ledger document of the same selection
numbers alike, so it is the key from each number to the record behind it.

**A client's document holds no internal name**: no ledger id, job id or `evidence/` path of the pod, nor the
engagement's slug. The render withholds a secondary fact that holds one, such as a line of output, and says so there.
It refuses the whole document when a part the reader cannot do without holds one, such as a title, the report text or
an asset. The internal ledger document holds everything the client's leave out.

**A kind of work names its views.** Its other documents are written by a reporter, such as a code audit's report, a
bug bounty's submissions or an OSINT dossier. Every kind of work also has `analysis.md`, which is the operator's own
and may hold internal names. A written document for a client keeps the rule on internal names too.

The operator renders another selection with `report render`, which never replaces a promoted document.

## Considered options

- The reporter writes every document: each change of the selection is a rewrite by a model.
- One numbering for the whole ledger: every document but the full one would be numbered with gaps, and the client
  would read an internal number.
- Order by severity alone: a critical finding whose effect nothing showed would open the report.
- Reproduction steps written by the reporter: a model's account of a command, where the command itself is on record.
- The command read from the job's script in the pod: a worker can rewrite that file, and the pod does not outlive the
  engagement.
- Report text as a file the reporter writes: it could change after its review, and no replay would hold it.
- An executive summary written apart: its figures would have to agree with a report it cannot count.
- Every kind of work rendered: a code audit's traces and a bug bounty's submissions are prose the ledger does not
  hold.
- An `evidence/` path renamed wherever it stands in a command: inside a URL or a quoted value it is what was sent, and
  a changed step is worse than a withheld one.
- The operator may promote a refused document: the refusal would become a confirmation to click through.

## Consequences

A view is rendered again when it is promoted, so the pod's copy never decides what ships. When a client's view has
changed since its review but still numbers alike, the reviewed text ships under a banner that says it is not current.

The internal ledger document and the inventory have no author, so no review judges them.

`docs/architecture/run.md` tells the documents of each kind of work and how close-out makes them.
