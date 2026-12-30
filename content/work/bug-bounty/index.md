# <Program name> — Findings index

<!-- The index of this engagement's per-finding reports (`deliverables/<finding id>.md`), for the operator who submits
     them. The reporter fills it from accepted findings only: every accepted finding is a row of the report table or
     of the appendix. A report names no ledger id and no evidence path, so this index is their key: each report's
     finding id, and the evidence file behind each attachment a report names. Secrets appear as evidence references,
     never as values. -->

## Program
- Program and platform · Policy as of (the date or version the rules of engagement carry) · Engagement window
- In scope (from `engagement.yaml`) · Out of scope · Rate limit and prohibited techniques
- Ineligible finding classes (from the rules of engagement) · Lowest severity given a report (`deliverable.min_severity`)
- Coverage the window or the rate limit cut short
- Version / date

## Reports
One row per report, in the order the ledger ranks the findings; Report is the file name under `deliverables/`, and
Title is the title the report carries.
| ID | Title | Severity | Affected asset | Status | Report |
|---|---|---|---|---|---|

## Attachments
One row per file a report names: the operator uploads it with that report under the name the report gives it.
| Report | Attachment (the name in the report) | Evidence file (`evidence/<path>`) | What it shows |
|---|---|---|---|

## Appendix — accepted findings without a report
Findings with no report of their own: rated below `deliverable.min_severity` (unrated ones included), or judged to
belong to an ineligible finding class. Each stays in the ledger.
| ID | Title | Severity | Affected asset | Status | Why no report |
|---|---|---|---|---|---|

Why no report, one of: `below threshold (min_severity <level>)` · `unrated` · `ineligible: <class as the rules of
engagement list it> — <what in the finding puts it there>`.

## Chains and shared root causes
Reports that only matter together, and findings that share a root cause, by ID: the operator submits them knowing
which.

## Loose ends
Test accounts and artifacts the testing left on the program's systems (cleanup ledger: `unresolved` items), for the
operator to clean up or declare.
