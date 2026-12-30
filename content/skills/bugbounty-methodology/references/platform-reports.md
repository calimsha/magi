# Writing a Platform Report

Scope: one self-contained report from one accepted finding: the four formats, the order of their fields, and
what each field takes from the ledger, the draft and the evidence. The ledger severity becomes the platform's in
`references/cvss-mapping.md` (Bugcrowd's VRT priority in `references/bugcrowd-vrt.md`); whether a finding gets a
report at all is `references/ineligible-classes.md`.

## What the first screen answers

Triage asks three questions in order: in scope? duplicate? how severe? The report answers each before the
reproduction starts: the asset exactly as the scope table lists it, the weakness and its root cause, and the
severity with its vector.

## The formats

The assignment names the platform (`deliverable.platform`: generic, hackerone, yeswehack or bugcrowd) and gives its
template; `generic` suits a program on any other platform.

| Format | Field order |
|---|---|
| generic | Header lines (program, asset, endpoint, weakness, severity, CVSS when asked), Summary, Steps to reproduce, Proof of concept, Impact, Remediation, References |
| HackerOne | Asset, Weakness (one entry of the platform's list), Severity (rating, CVSS 3.1 vector, base score), Title, Description (summary, steps, supporting material and references, recommended fix), Impact |
| YesWeHack | Bug details (bug type, scope, endpoint, vulnerable part and its name, payload, technical environment, application fingerprint, CVE, impact category, IP used), CVSS, Title, Bug description (description, exploitation, impact, possible fix), Attachments |
| Bugcrowd | Title, Target (a name from the program's target list), URL / location, Technical severity (one VRT entry and its P1 to P5 priority), Description (summary, steps, impact, attachments and references, fix) |

The operator pastes each field into the platform's form. A field the evidence does not give, an optional
YesWeHack one, is left out and never guessed. A report holds no ledger id, no
job id and no `evidence/` path (`rules/core.md` §3): the index gives each report's finding and the evidence file
behind each attachment.

Bugcrowd's severity field is a taxonomy entry, not a vector: the entry for the root cause and the priority, chosen
by `references/bugcrowd-vrt.md`, which also holds the class-to-entry table.

## The fields

- **Asset or scope**: the finding's `affected`, matched to the scope row it falls under and spelled as the row
  spells it.
- **Weakness**: one CWE for the root cause, not the symptom (an XSS is CWE-79 whatever it steals), as the closest
  entry the platform lists. For a class its list lacks (template injection, mass assignment and prototype
  pollution on HackerOne's) the nearest parent: Code Injection (CWE-94) or Improper Input Validation (CWE-20).
  The table below covers the common classes.
- **Title**: weakness, asset and impact in one line: "Stored XSS in the support console of app.example.com lets
  any user act as an agent". At most 150 characters on HackerOne, at most 250 on YesWeHack, whose generated form
  is `<CVE> <bug type> on <scope> through <endpoint> via <vulnerable part> <part name> leads to <impact>`.
  Keep the endpoint or parameter in the title. The reporting honesty rules for
  every field are in `skill_ref('web-methodology', 'reporting-and-standards')`, "Reporting honesty".
- **Summary**: three or four sentences: the component, the root cause, who can exploit it. Not the story of the
  hunt.
- **Steps**: numbered. Which test account plays attacker and which victim, and how each was obtained; one request
  and response per essential step, with the real values from the evidence and `<ANGLE_BRACKETS>` for anything that
  changes per run; the expected result and the actual one.
  The reproduction is the confirmed core in its minimal complete form; other affected endpoints go in one line
  under the Summary, reproducible by the same steps, never a reproduction apiece.
- **Proof**: each attachment by its file name and what it shows. A screenshot only where text cannot show the result.
- **Impact**: stated, not implied: "an unauthenticated attacker reads any file the web user can reach, including
  `<path>`, shown by reading `/etc/hostname`". For a logic flaw, the money or account it moves: the amount, account
  type, boundary crossed.
- **Fix**: one concrete change at the root cause.

## Weakness (CWE) by class

| Class | CWE |
|---|---|
| Cross-site scripting (reflected, stored, DOM) | CWE-79 |
| SQL injection | CWE-89 |
| OS command injection | CWE-78 |
| Code injection | CWE-94; template injection CWE-1336 |
| Insecure deserialization | CWE-502 |
| XML external entity | CWE-611 |
| Server-side request forgery | CWE-918 |
| Path traversal | CWE-22 |
| Unrestricted file upload | CWE-434 |
| Object-level access (IDOR, BOLA) | CWE-639; CWE-862 when no check exists, CWE-863 when the check is wrong |
| Function-level access, privilege escalation | CWE-862, CWE-863; CWE-269 when privileges are managed wrongly |
| Authentication bypass | CWE-287; CWE-306 for a critical function with none |
| Weak password recovery | CWE-640 |
| No limit on authentication attempts | CWE-307 |
| Session fixation, insufficient expiration | CWE-384, CWE-613 |
| Token signature not verified (JWT) | CWE-347 |
| Cross-site request forgery | CWE-352 |
| Open redirect | CWE-601 |
| Information exposure | CWE-200 |
| Hard-coded credentials | CWE-798 |
| Mass assignment | CWE-915 |
| Prototype pollution | CWE-1321 |
| HTTP request smuggling | CWE-444 |
| Clickjacking | CWE-1021 (HackerOne's list has UI Redressing, CAPEC-103) |
| Permissive CORS policy | CWE-942 |
| Race condition | CWE-362 |
| Business logic flaw | CWE-840 |

## The index

`deliverables/index.md` (template `index.md`) is the operator's key to the set, never a platform document. Its
Reports table gives each report's file, title, severity and asset; its Attachments table maps each name a report
uses to the `evidence/` file behind it; its appendix lists every accepted finding without a report with one reason
(`below threshold`, `unrated`, `ineligible: <class> — <what places it there>`); `Chains and shared root causes`
lists findings by ID for the operator's submission order, and `Loose ends` the test accounts and artifacts left on
the program's systems. A finding appears in the Reports table or the appendix, never in both and never in neither.

## What never goes in

- A secret, token or key as a value: the name of the attachment that holds it (`rules/core.md` §8).
- A real user's personal data.
- Payload catalogues and scanner output: the finding is the class and the minimal demonstration.
- Severity language beyond the evidence.
- An impact that was not demonstrated: say what was not tried instead.

## Next steps

- Computing the CVSS vector and score → `references/cvss-mapping.md`
- Deciding a finding gets no report → `references/ineligible-classes.md`
- A shared root cause or a known issue → `references/duplicate-avoidance.md`
- A report for a client rather than a program → `skill_ref('web-methodology', 'reporting-and-standards')`
