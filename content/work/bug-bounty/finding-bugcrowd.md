# <Finding title> — <Program name> — Bugcrowd report

<!-- One finding in the fields of Bugcrowd's report form: Summary Title, Target, Technical Severity (a VRT entry), URL/
     Location of vulnerability (optional), Description and Attachments. The Description sections are the ones the form
     pre-populates: Overview, Walkthrough and POC, Vulnerability Evidence, Demonstrated Impact. The reporter fills it
     from the accepted finding, its draft, its review and the evidence they cite; nothing is stated that the evidence
     does not show; the operator pastes each field. The platform reads the report as written: it names its finding by
     its title and an attachment by its file name alone, and holds no ledger id, no job id and no path of the pod; the
     index holds those. A secret is named by the attachment that holds it, never by its value; no third party's data
     is quoted.
     Sources (checked 2026-12-03):
     - https://docs.bugcrowd.com/researchers/reporting-managing-submissions/reporting-a-bug/ (form fields)
     - https://github.com/bugcrowd/vulnerability-rating-taxonomy (VRT; P1 Critical … P5 Informational, a baseline)
     - https://bugcrowd.com/vulnerability-rating-taxonomy (current VRT release) -->

## Summary Title
<The type of bug, where it was found and the overall impact, in one line.>

## Target
<The affected target exactly as the program's brief lists it; `Other` only when the brief lists none that fits and the
affected asset is not marked out of scope.>

## Technical Severity
- **VRT entry**: <`Category > Subcategory > Variant`, as the current VRT names it: the entry that matches the root cause>
- **VRT baseline priority**: <P1 Critical | P2 High | P3 Medium | P4 Low | P5 Informational | Varies — the entry's
  baseline in the VRT>
- **Rationale** (for the operator and the reviewer, not a form field): <one sentence: the attacker position and the
  impact shown; the baseline is advisory, the program brief and its own overrides and the reviewing engineer's
  rating decide, so say whether the shown impact supports the baseline or argues for another priority; and the
  ledger severity — that it agrees, or why it differs>

## URL/Location of vulnerability
<Optional: the URL, endpoint, parameter or component where the bug is.>

## Description
### Overview
What the vulnerability is: the component, the root cause and who can exploit it, in three or four sentences.

### Walkthrough and POC
Numbered and replayable by a reader with no context: which test account and how it was obtained, one request and
response per essential step (variables in `<ANGLE_BRACKETS>`), the expected result and the actual one.

### Vulnerability Evidence
Each attachment the operator uploads, by its file name alone (`idor-invoice-response.txt`), and what it shows.

### Demonstrated Impact
What an attacker achieves, stated: on whose data or accounts, at what scale; what was not tried. Then the fix that
closes the root cause, not only this request.
