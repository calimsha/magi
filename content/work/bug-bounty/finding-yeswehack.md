# <Finding title> — <Program name> — YesWeHack report

<!-- One finding in the field order of YesWeHack's report form: bug details, CVSS, title, bug description,
     attachments. The reporter fills it from the accepted finding, its draft, its review and the evidence they cite;
     nothing is stated that the evidence does not show; the operator pastes each field. Leave an optional field out
     when the evidence does not give it. The platform reads the report as written: it names its finding by its title
     and an attachment by its file name alone, and holds no ledger id, no job id and no path of the pod; the index
     holds those. A secret is named by the attachment that holds it, never by its value; no third party's data is
     quoted. -->

## Bug details
- **Bug type**: <name (CWE-NNN), from the platform's list>
- **Scope**: <the asset as the program's scope lists it>
- **Endpoint**: <the path or URL of the vulnerable endpoint>
- **Vulnerable part**: <cookie | get-parameter | header | http-method | path | post-parameter | other> ·
  **Part name**: <the parameter, header or cookie>
- **Payload**: <the minimal request or value that proves it; no secret values>
- **Technical environment**: <OS, browser, tools and versions used; under 250 characters>
- **Application fingerprint** (optional): <stack and framework>
- **CVE** (optional): <CVE-YYYY-NNNN>
- **Impact**: <the platform's impact category that fits best>
- **IP used**: <the address the testing came from, when the evidence records it>

## CVSS
- **Vector**: `CVSS:3.1/AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_` · **Base score**: <0.0–10.0> · **Rating**: <rating>
- **Rationale** (for the operator and the reviewer, not a form field): <one sentence: the attacker position and the
  ledger severity — that it agrees, or why it differs>

## Title
<Under 250 characters: `<CVE> <bug type> on <scope> through <endpoint> via <vulnerable part> <part name> leads to
<impact>`.>

## Bug description
### Description
What the vulnerability is: the component, the root cause and who can exploit it, in three or four sentences.

### Exploitation
Numbered and replayable by a reader with no context: which test account and how it was obtained, one request and
response per essential step (variables in `<ANGLE_BRACKETS>`), the expected result and the actual one.

### Impact
What an attacker achieves, stated: on whose data or accounts, at what scale; what was not tried.

### Possible fix
The fix that closes the root cause, not only this request.

## Attachments
Each attachment by its file name alone (`idor-invoice-response.txt`) and what it shows.
