---
name: bugbounty-methodology
description: "Bug bounty work starts from the program's published text as the contract: scope table, asset tiers, severity caps, exclusions, technique limits, safe harbour. Methodology and routing spine for the bugbounty engagement type — ranking surface and hypotheses by the impact a program pays for, the finding classes a program does not pay for (kept in the ledger, listed in the index appendix, never given a report of their own), duplicate avoidance by root cause and what follows a submission (duplicate ruling, retest), one self-contained report per finding in the generic, HackerOne, YesWeHack or Bugcrowd format, and the severity mapping: a CVSS 3.1 vector and score by hand, or Bugcrowd's VRT entry and P1–P5 priority. Use when the engagement type is bugbounty: a stage that sizes the program or ranks its surface, a handler drafting a finding a report can be built from, the reporter writing the per-finding set, the reviewer checking its severity. The test technique for a class is its web-* skill (index: web-methodology); source in hand is code-audit-methodology."
cwe: []
---

# Bug Bounty Methodology — Program Rules, Impact First, Platform Reports

On a bug bounty the program decides scope, payment and duplicates, and a triager reading fast decides severity.
The technique for each class is its own
`web-*` skill (index: `web-methodology`).

## Reference Index

| Reference | Covers |
|---|---|
| `references/program-scope.md` | The program's text as it reaches you: scope table, tiers and caps, exclusions, technique and rate limits, safe harbour, reward table, severity scale |
| `references/impact-first-prioritisation.md` | Ranking surface by attacker position and demonstrated impact; chains; the minimal proof; depth versus breadth |
| `references/ineligible-classes.md` | `roe.ineligible` as reporting guidance: who judges, class wording, chains, the appendix row |
| `references/duplicate-avoidance.md` | A flaw found in several places or likely known, a duplicate ruling, a retest: duplicate rules, root-cause discipline |
| `references/platform-reports.md` | The per-finding report: four formats, fields, CWE by class, the index |
| `references/cvss-mapping.md` | Ledger severity to a CVSS 3.1 vector and score by hand: metrics, lookup tables, worked vectors, other scales |
| `references/bugcrowd-vrt.md` | A Bugcrowd report: form fields, VRT structure, class-to-entry table, null priority, overrides |

A stage that sizes the program or ranks its surface opens `program-scope`, then `impact-first-prioritisation`.
The reporter opens `platform-reports`, `cvss-mapping` and `ineligible-classes`, and `bugcrowd-vrt` when
`deliverable.platform` is bugcrowd; the deliverable reviewer `cvss-mapping` (`bugcrowd-vrt` on Bugcrowd) and
`ineligible-classes`.

## Principles

- **The program's text is the contract.** The scope table, exclusions and technique limits reach you as the
  rules-of-engagement block and the standing orders; `scope.out` and prohibited techniques bind as `rules/core.md` §1 says. A name
  the table covers that `scope.in` does not list is a `scope` gate; an excluded asset is a refusal, not a finding.
- **Rank by impact before opening a tool:** what an attacker gets (another tenant's data, an account, code
  execution, money) from the position they start in.
- **Findings stay in the ledger whatever their class.** Record what you confirm at its honest severity and
  root cause. The classes the program does not pay for (`roe.ineligible`) reach the reporter alone, which lists
  such a finding in the index appendix instead of writing a report (`references/ineligible-classes.md`).
- **Prove on your own accounts, then stop.** The proof shows the impact on test accounts you hold and data you
  planted: one record, not the table. A credential recovered from a response is evidence of exposure; using it
  is a `cred-use` gate (`rules/core.md` §2). Never a third party's account or personal data.
- **One root cause, one report.** Further instances of a flaw extend one draft's list of affected assets
  (`references/duplicate-avoidance.md`).
- **Nothing here submits.** The reports are files the operator reads and submits. No worker contacts the
  platform or the program, and the `disclosure` gate is denied on this type.

## A draft a report can be built from

The reporter builds the platform report from the finding draft, its review and its evidence alone. Each draft
carries:

- the asset exactly as the program's scope lists it, and the endpoint, method and parameter;
- the weakness in a phrase (the class, never the payload) and the root cause: why it works;
- the attacker position: anonymous, any registered user, a given role, or a victim who must act; and which test
  accounts played attacker and victim;
- steps replayable from the draft, one request and response per essential step, evidence in `evidence/` cited
  by reference;
- the impact you observed (what was read or changed, on whose object) and what you did not try;
- a one-line fix when the cause is clear, and whether the finding is a link of a chain (`record_chainlink`).

## Severity

Rate the draft on the ledger scale (critical, high, medium, low, info) from the impact you demonstrated and the
attacker position. A hypothesised impact is not the rating; every privilege needed beyond an anonymous request
and every victim action lowers it. The program's own severity examples, which the reviewer rates by, outrank this. The reporter
maps the ledger severity to the platform's at close-out (`references/cvss-mapping.md`); the draft's severity is
not rewritten for it.

## Next steps

- Program read and surface ranked → map and test inside it: `skill_ref('web-recon', 'attack-surface-mapping')`,
  then the class's `web-*` skill through the index in `web-methodology`.
- A scope row that is not a web application → its own methodology: `mobile-methodology` for apps,
  `thick-client-methodology` for desktop clients, `cloud-methodology` for cloud assets,
  `llm-testing-methodology` for AI features, `web3-methodology` for smart contracts and bridges; source code the operator provides →
  `code-audit-methodology`.
- A finding confirmed → the draft above, then the reviewer; at close-out the reporter continues in
  `references/platform-reports.md`.
- A credential or foothold that may reach another in-scope asset → record where it may lead (`record_cred`
  `suspected_on`, `record_chainlink` with `status: hypothesis`); new surface is the operator's allocation.
