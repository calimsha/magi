---
status: accepted
---

# A ban in words is read against the harness's scans

The harness starts most of the reconnaissance by itself, and those scans read settings. A client writes "no automated
vulnerability scanners" or "tell no third party about us" in a brief. The sessions read such a sentence in their prompts; a
scan has nobody to read it.

## Decision

**An engagement names the scans that never run on it**, by `roe.scan.never`, a list of pipelines. It stands in place of the
target owner's as every field of `roe.scan` does. The one check that decides whether a pipeline may start asks it first, so the
harness, a scout and the list a scout chooses from give one answer. A client's list holds the search by a search service: its
key holds for the whole stack, and whether a client is named to that service is decided for each engagement.

**The planner's reading of the brief holds each ban against the pipelines before the first one starts.** It is handed the
brief, `roe.prohibited` and what each pipeline's file says it does and whom it contacts. What a ban forbids whole joins the list
without a question, so an unattended run goes on. What it forbids in part or may forbid is put to the operator, and so are bans
nobody read. The reading can only restrict.

**A ban puts a pipeline on the list once.** The marker of the reading keeps the pair of the pipeline and the sentence, and what
the operator takes off the list stays off it, whatever is read again.

## Considered options

- Show each scan the bans as it starts: a call of a model for each run, by a hundred hosts, and an answer that may differ from
  one host to the next.
- Match words of the ban with words of the pipelines: "scanner", "crawl" and "third party" stand in permissions as well, and a
  ban in another language matches nothing.
- Put every reading to the operator: a programme's page holds twenty bans, most of them on conduct, and an unattended run would
  stop at each start.
- Apply an uncertain ban too: a scan left out in silence is a gap in the report that nobody chose.
- Let the scans start where nobody read the bans, with a line in the log: what a scan sent cannot be taken back.
- A term for each ban in the settings, such as "third parties: no": the operator would learn a second vocabulary beside the
  pipelines, and a new pipeline would have to be placed in it.

## Consequences

A model reads the ban, so one it misreads binds the sessions alone; the list, and the sentence in the journal, are the
operator's to check. An update that changes what a pipeline's file says has the bans of each engagement read again at its next
start. A ban written while a run goes on holds for its scans from the next start; the list holds at once.

`docs/security.md` S5 states the property and its limits.
