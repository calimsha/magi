# Ineligible Classes — Reporting Guidance

Scope: a finding class the program does not pay for (`roe.ineligible`) from the reporting side: who judges, how to
read a class, what a chain changes, and the index row that replaces the report. The setting exists on bug bounty
engagements only; it reaches the reporter and the deliverable reviewer, not the handler.

## What the harness does with it

- A handler records every finding it confirms, whatever its class; the ledger keeps it.
- At close-out the reporter judges each candidate against the list: a finding it judges to belong to a listed
  class gets no report file and one row in the index appendix; every other candidate gets its report.
- The reviewer holds the same list and flags a mismatch either way.
- The ledger has no class field: the reporter's judgement is the whole classification.

## Judging a finding against a class

1. **Name the finding by its mechanism and its evidence**, not by its title or the handler's label. A draft
   called "missing rate limit" whose steps show a million-guess takeover of a reset code is an
   authentication-bypass finding.
2. **Read the class as its wording gives it.** A qualifier ("unless", "without demonstrated impact", "on pages
   with no sensitive action") is part of the class. Judge against the brief's wording when it spells it out, else
   against the class name and the evidence.
3. **An exception met is an eligible finding.** Write the report and put the demonstrated impact in its first
   paragraph.
4. **A demonstrated chain is judged by where it ends.** When the evidence shows the chain, the report covers its
   impact and names every step; the finding is eligible. The ledger finding that was only a link (self-XSS
   beside the chain's account takeover) gets an appendix row: `ineligible: self-XSS — a step of F-012`. A chain
   the evidence only suggests leaves each link judged alone.
5. **Skip only a finding that plainly is of the class.** When the wording and the evidence leave it open, write
   the report and say so in the hand-back: the operator decides before anything is submitted.

## The appendix row

```
| F-007 | Self-XSS in the profile bio | low | app.example.com | open | ineligible: self-XSS — runs only in the author's own session; no path to a second user shown |
```

- The class is quoted as the rules of engagement list it; the reason is one sentence on what in the finding
  places it there.
- A finding below `deliverable.min_severity` and an unrated one are listed in the same table with their reason
  (`below threshold (min_severity low)`, `unrated`); the assignment names them.

## Classes programs commonly list, and what usually lifts them

| Class as listed | Usually eligible when | The proof to show |
|---|---|---|
| Self-XSS | It reaches another user: stored, or fired from a link the victim opens without pasting anything | A second account's session running it |
| Missing rate limiting | It enables takeover, harvesting of sensitive data or abuse with a cost | The abuse itself, with counts |
| Missing security headers or cookie flags | The absence is exploited: a frameable page with a sensitive one-click action; a session stolen through script because the cookie lacks HttpOnly | The exploit, not the header |
| Clickjacking | The framed page performs a sensitive state change in one click | The framing page and the resulting change |
| CSRF on logout or non-sensitive actions | The forged action changes sensitive state | The state change |
| Version banners, stack traces, verbose errors | The disclosed version has a known flaw you exploited, or the output carries a secret | The exploit, or the secret as a reference |
| Open redirect | It completes an OAuth or SSO token or code leak | The leak |
| Username or email enumeration | Rarely lifted; it is a link of a takeover chain when it feeds one | The chain |

Denial of service and volumetric load are never lifted: they are prohibited techniques, not only ineligible ones
(`references/program-scope.md`).

## Next steps

- The index appendix and the report formats → `references/platform-reports.md`
- A link that makes an excluded class payable → `references/impact-first-prioritisation.md`
