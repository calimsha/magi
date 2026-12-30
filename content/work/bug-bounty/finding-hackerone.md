# <Finding title> — <Program name> — HackerOne report

<!-- One finding in the field order of HackerOne's Submit Report form: asset, weakness, severity, title, description,
     impact. The reporter fills it from the accepted finding, its draft, its review and the evidence they cite;
     nothing is stated that the evidence does not show; the operator pastes each field. The platform reads the report
     as written: it names its finding by its title and an attachment by its file name alone, and holds no ledger id,
     no job id and no path of the pod; the index holds those. A secret is named by the attachment that holds it,
     never by its value; no third party's data is quoted. -->

## Asset
<The in-scope asset exactly as the program's scope table lists it, then the endpoint or component.>

## Weakness
<The platform's weakness entry, `name (CWE-NNN)`: the one the root cause is.>

## Severity
- **Rating**: <None | Low | Medium | High | Critical>
- **CVSS 3.1 vector**: `CVSS:3.1/AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_`
- **Base score**: <0.0–10.0>
- **Rationale** (for the operator and the reviewer, not a form field): <one sentence: the attacker position, the
  asset's severity cap when the scope table sets one, and the ledger severity — that it agrees, or why it differs>

## Title
<At most 150 characters: the type of vulnerability, the impacted asset and the impact.>

## Description
### Summary
What the vulnerability is: the component, the root cause and who can exploit it, in three or four sentences.

### Steps to reproduce
Numbered and replayable by a reader with no context: which test account and how it was obtained, one request and
response per essential step (variables in `<ANGLE_BRACKETS>`), the expected result and the actual one.

### Supporting material and references
Each attachment the operator uploads, by its file name alone (`idor-invoice-response.txt`), and what it shows;
standards and advisories.

### Recommended fix
The fix that closes the root cause, not only this request.

## Impact
What an attacker achieves, stated: on whose data or accounts, at what scale; what was not tried.
