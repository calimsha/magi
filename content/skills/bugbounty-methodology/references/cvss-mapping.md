# CVSS Mapping — Ledger Severity to a CVSS 3.1 Vector and Score

Scope: the CVSS 3.1 base vector and score a HackerOne or YesWeHack report carries, computed by hand from the
evidence, and how it sits beside the ledger severity.

## The scales

| Ledger severity | CVSS 3.1 rating | Base score |
|---|---|---|
| critical | Critical | 9.0 – 10.0 |
| high | High | 7.0 – 8.9 |
| medium | Medium | 4.0 – 6.9 |
| low | Low | 0.1 – 3.9 |
| info | None | 0.0 |

## The metrics, read off the evidence

Each metric is what the steps and the proof show, not the best case the finding hints at.

| Metric | Values | Rule for web findings |
|---|---|---|
| AV attack vector | N network, A adjacent, L local, P physical | N for anything reached over the internet: nearly every web finding |
| AC attack complexity | L low, H high | L, unless success needs a condition the attacker does not control (winning a race, a particular configuration, a network position): then H |
| PR privileges required | N none, L low, H high | The privilege held before the attack: N anonymous; L any ordinary account, a self-registered one included; H an administrator-class account |
| UI user interaction | N none, R required | R when a victim must click, open or visit; N otherwise |
| S scope | U unchanged, C changed | C when the vulnerable component and the impacted one are different security authorities (an XSS in the application harming the user's browser session; an SSRF reaching a cloud metadata service); U otherwise |
| C, I, A confidentiality, integrity, availability | H high, L low, N none | H: total loss of that property, or of the data class that matters (every record, full account control); L: limited (some records, a bounded change); N: none. What the proof showed |

PR is measured before the attack: the privilege an exploit gains is impact (C, I, A), never PR.

## Computing the score

1. Weights. AV: N 0.85, A 0.62, L 0.55, P 0.2. AC: L 0.77, H 0.44. PR: N 0.85; L 0.62 (0.68 when S is C); H 0.27
   (0.5 when S is C). UI: N 0.85, R 0.62. C, I, A: H 0.56, L 0.22, N 0.
2. Impact. Read it from the table below by the C, I, A letters (their order does not matter), or compute
   ISS = 1 − (1 − C)(1 − I)(1 − A); with S unchanged Impact = 6.42 × ISS; with S changed
   Impact = 7.52 × (ISS − 0.029) − 3.25 × (ISS − 0.02)^15.
3. Exploitability = 8.22 × AV × AC × PR × UI. For AV:N and AC:L read it from the second table; for another AV or
   AC multiply that value by (AV ÷ 0.85) × (AC ÷ 0.77).
4. Impact 0 or less gives 0.0. Otherwise S unchanged: Roundup(min(Impact + Exploitability, 10)); S changed:
   Roundup(min(1.08 × (Impact + Exploitability), 10)).
5. Roundup is the next tenth, an exact tenth staying: 4.0 is 4.0, 4.01 is 4.1. Work to five decimals first.

| C, I, A | ISS | Impact, S:U | Impact, S:C |
|---|---|---|---|
| H H H | 0.915 | 5.873 | 6.048 |
| H H L | 0.849 | 5.451 | 5.971 |
| H H N | 0.806 | 5.177 | 5.758 |
| H L L | 0.732 | 4.701 | 5.269 |
| H L N | 0.657 | 4.217 | 4.717 |
| H N N | 0.560 | 3.595 | 3.993 |
| L L L | 0.525 | 3.373 | 3.733 |
| L L N | 0.392 | 2.514 | 2.727 |
| L N N | 0.220 | 1.412 | 1.436 |

| Exploitability, AV:N and AC:L | PR:N | PR:L | PR:H |
|---|---|---|---|
| S:U, UI:N | 3.887 | 2.835 | 1.235 |
| S:U, UI:R | 2.835 | 2.068 | 0.901 |
| S:C, UI:N | 3.887 | 3.110 | 2.286 |
| S:C, UI:R | 2.835 | 2.268 | 1.668 |

Worked: stored XSS by an ordinary user, seen by others, `AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N`. Impact (L L N,
S:C) 2.727; Exploitability (S:C, UI:R, PR:L) 2.268; 1.08 × (2.727 + 2.268) = 5.3946, which rounds up to 5.4
Medium. Worked: any user reads and edits other tenants' records, `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`. Impact
(H H N, S:U) 5.177; Exploitability (S:U, UI:N, PR:L) 2.835; the sum 8.012 rounds up to 8.1 High.

## Vectors for common findings, as proven

Vectors follow `CVSS:3.1/`.

| Finding as proven | Vector | Score |
|---|---|---|
| Pre-auth OS command execution | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H | 9.8 Critical |
| Authenticated user becomes administrator | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H | 8.8 High |
| Pre-auth SQL injection, read only | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N | 7.5 High |
| Any user reads and edits other tenants' records | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N | 8.1 High |
| Any user reads other tenants' records | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N | 6.5 Medium |
| Account takeover through reset-link poisoning, the victim opens the mail | AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N | 8.1 High |
| SSRF returns cloud metadata credentials | AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N | 8.6 High |
| Blind SSRF, internal port scan only | AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N | 5.8 Medium |
| Reflected XSS on the application origin | AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N | 6.1 Medium |
| Stored XSS by an ordinary user, seen by others | AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N | 5.4 Medium |
| CSRF on a state-changing action | AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N | 4.3 Medium |
| Version banner disclosure | AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N | 5.3 Medium |

## Beside the ledger severity

- The qualitative ledger tier comes from the shared rubric (`skill_ref('web-methodology', 'severity')`); the vector
  is computed from the same evidence afterwards. When the intuitive tier and the computed CVSS band disagree,
  recheck the metrics — often attack complexity, privileges required or one of the three impact ratings was scored too generously —
  and change only a value the evidence does not support. Leave a supported vector as computed and explain any
  remaining difference in the Rationale line; never edit a metric to force a tier.
- The report never rewrites the ledger severity, and never raises a metric to reach a higher band or lowers one
  to reach a lower band.
- The platform rating is the band of the score computed from the evidenced vector, unless the brief gives the
  program's own severity table or examples for this class: then that rating stands, the vector and score still as
  computed.
- When the platform rating and the ledger severity differ, the Rationale line says so in one clause. Usual causes:
  a metric taken from the worst case instead of the proof (recheck PR, UI, C, I, A); CVSS overrating a low-value
  class (a banner or open redirect is Medium by formula); a ledger rating that weighed the asset's value.
- A severity cap the scope row sets on the asset is stated beside the rating (HackerOne applies an asset's
  maximum severity to the score); the vector is not edited for it.
- Base metrics only: temporal and environmental ones are the platform's.

## Other scales

- **CVSS 3.0**: same base metrics and formulas; the prefix is `CVSS:3.0/` and the score can differ by a tenth
  through rounding; write the prefix the program's calculator names.
- **CVSS 4.0**: its score comes from a macro-vector lookup, not a hand formula. Report the 3.1 vector as computed
  and name the program's scale on the Rationale line; the operator re-enters the vector in the program's
  calculator.
- **VRT**, Bugcrowd's taxonomy: a category, subcategory and variant with a priority from P1 (critical) to P5
  (informational), not a score. The `bugcrowd` template carries the entry and priority; the entry, the class table
  and the null-priority ("varies") rule are `references/bugcrowd-vrt.md`. On any other template the VRT row goes
  beside the ledger severity.
- **A program's own table**, with examples per class and tier: its rating on the Severity line, the ledger
  severity beside it.

## Next steps

- Placing the vector and rating in the report → `references/platform-reports.md`
- The class's own severity cues → its `web-*` skill, through the index in `web-methodology`
