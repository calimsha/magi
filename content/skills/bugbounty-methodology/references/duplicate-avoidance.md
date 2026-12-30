# Duplicate Avoidance

Scope: how a program decides a duplicate, what can be checked from inside this harness, and the root-cause
discipline that keeps one flaw one report.

## How programs decide

A duplicate is a root cause already reported, resolved or listed as known, not the same endpoint. The first valid
report wins; a later one is closed, often unpaid. Triage asks "duplicate?" after "in scope?" and before severity.

## What can be checked here

- **Not the platform.** The program's disclosed reports and public activity sit on the platform's host, which is
  neither a target nor in scope: never open a `scope` gate for it (`references/program-scope.md`).
- **What the program knows.** Known issues and reports already resolved stand in the reviewer's and the reporter's
  rules of engagement, and each draft is compared against them. Before a long hunt, a handler asks the planner whether
  the brief lists its root cause (`ask_planner`).
- **The ledger.** This engagement's other findings: sweep for the same root cause before drafting a new one.
- **The operator's last check.** The operator checks the platform's disclosed list at submission. Make it quick:
  each report's Summary names the root cause first, and its asset, endpoint and parameter are the search terms
  for the program's disclosed reports, changelog and hall of fame.

## Root-cause discipline

- **In a draft**, state the root cause in one sentence: the component and the control that is missing or wrong.
  A second endpoint with the same cause is added to the first draft's affected list, not drafted again.
- **Distinct causes stay distinct.** Two different missing checks on one endpoint are two findings; one missing
  check on twenty endpoints is one.
- **In a report**, the Summary names the root cause in its first sentence; the index lists shared causes by ID
  (`Chains and shared root causes`), and the operator submits them knowing which.
- **Against a known issue** the brief lists, the Summary says what differs: another endpoint, another bypass
  condition, a wider impact. A report that cannot say so is the duplicate.
- **Timestamps** come from the evidence (the dated request and response).

## After submission

These happen on the platform and belong to the operator.

- **A duplicate ruling** is disputed on the Summary's "what differs" sentence: the earlier report's root cause
  against this one's, with dated evidence; a different cause, or an impact the earlier report did not show, is the
  reply. A report that cannot say what differs is not appealed.
- **A retest** is requested by the program after a fix. It runs only when the operator says the program asked and
  the engagement window and scope still hold: on the test accounts the draft names, with the draft's own steps and
  nothing wider. A bypass found by the retest is a finding
  of its own with the first one's ID as a chain link (`record_chainlink`), reported as "bypass of the fix for
  <title>", never an edit of the first report.
- **Fixed means one root cause fixed.** A second instance of the same cause found after a fix is a new report that
  cites the fixed one, not a reopened duplicate.

## Next steps

- Writing the Summary and the steps → `references/platform-reports.md`
- Finding a flaw's other instances before drafting → the class's `web-*` skill, through `web-methodology`
