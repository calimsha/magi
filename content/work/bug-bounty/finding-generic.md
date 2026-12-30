# <Finding title>

<!-- One finding, one self-contained report for a triager who reads nothing else. The reporter fills it from the
     accepted finding, its draft, its review and the evidence they cite; nothing is stated that the evidence does not
     show. The platform reads the report as written: it names its finding by its title and an attachment by its file
     name alone, and holds no ledger id, no job id and no path of the pod; the index holds those. A secret is named
     by the attachment that holds it, never by its value; no third party's data is quoted. -->

- **Program**: <name> · **Confirmed**: <YYYY-MM-DD, from the evidence>
- **Affected asset**: <as the program's scope lists it> · **Endpoint or component**: <URL, method, parameter>
- **Weakness**: <the class, with its CWE ID when one fits>
- **Severity**: <critical | high | medium | low | info> — <one sentence: the attacker position the rating rests on;
  the program's own scale beside it when the brief names one>
- **CVSS 3.1** (only when the program asks for one): `CVSS:3.1/AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_` — <score>

## Summary
What the vulnerability is, where, and who can exploit it: three or four sentences.

## Steps to reproduce
Numbered and replayable by a reader with no context: which test account and how it was obtained, one request and
response per essential step (variables in `<ANGLE_BRACKETS>`), the expected result and the actual one.

## Proof of concept
Each attachment by its file name alone (`idor-invoice-response.txt`) and what it shows.

## Impact
What an attacker achieves, stated: on whose data or accounts, at what scale; what was not tried.

## Remediation
The fix that closes the root cause, not only this request.

## References
Standards, advisories, vendor documentation.
