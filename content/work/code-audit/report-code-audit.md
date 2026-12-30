# <Project> — Source audit report

<!-- Structure for a whitebox source audit. Every claim below the provenance block is unverifiable without it. The
     client reads this document as written. It names a finding, an occurrence and an entry point by the number the
     assignment's "Report numbering" block gives it, copied as it is written there, and holds no ledger id and no
     job id. It cites a file the client receives with it as attachments/<path>, where <path> is the file's path
     under the pod's evidence directory: close-out delivers each cited file beside the report under that name. -->

## Provenance
- Source root(s) · Upstream · Branches audited and the commit audited on each (pinned in scope, or the default branch's head at the first clone)
- Branch containment (`git branch -r --contains`) · Project version file
- Analyser database build parameters · Analysers and versions · Calibration results (known-positive harness)

## Executive summary
Headline results and the affected-version picture in one page.

## Scope and methodology
- Components in scope (and vendored code excluded) · Priority surfaces worked
- Static analysis performed (stock packs vs custom models and why) · Dynamic verification setup (local instances per branch)
- Coverage breakdown by verdict: the ledger's COVERAGE and track counts, read as given (each audit surface is one item; never a repository row's count)

## Findings summary
One row per accepted finding, in the order of the report numbering.
| # | Title | Severity | Component | Affected branches | Verification |
|---|---|---|---|---|---|

## Findings
One section per accepted finding, in the same order:
- **<number> — Title** · Severity and rationale
- Component and entry point
- Occurrences: each holding occurrence beyond the finding's own (the numbers the block lists after the finding's, ending `.2`, `.3`) under its finding, never a finding of its own — its entry point and severity (the finding's is the highest)
- Entry points: under the finding and under each occurrence, every holding entry point (the numbers ending `.e1`, `.e2`) in one table, the caller or route it is entered through and its proof — never a finding or an occurrence of its own
- Source trace: the `file:line` chain from entry point to sink, and the auth state on that path
- Verification, one of three levels: `verified, real path` (the attacker's input reached the sink through the shipped
  entry path and its real credential or flow), `verified, stand-in` (the draft's Fidelity section names what was
  replaced: a `custom_auth` hook, a stubbed identity provider, a cache-seeded key, a direct call of the function) or
  `unverified`; with the reproduction's exact steps against the local instance and the draft's Fidelity text
- Affected-version matrix for this finding (one row per in-scope branch, verified at runtime on it)
- Impact · Remediation (code-level) · References

## Chains
The ledger's chain links in order, each with the number of the finding that makes the hop and its status; then each
chain finding (a finding composed of others) with the links its draft cites.

## Affected-version matrix
| Branch | Commit | <number of the first finding> | <of the second> | … |
|---|---|---|---|---|

## Negative results and clean surfaces
For each surface checked and found clean: what was checked, by what method, and the control that
makes the clean decisive (what would have shown if it were present).
The ledger's dead ends, each with what was tried and the failure that never changed, by status: standing
(settled), unconfirmed (status claimed or unconfirmed: one session's claim no other session confirmed; say so)
or refuted (by the finding that disproves it: its number, or what it showed when it has none).

## Disclosure
Status of vendor contact (gated; none without sign-off) and the timeline.

## Appendix
Attachments (every `attachments/<path>` this report cites, with what it shows; a file is cited only when its path holds no space and does not end in a dot, and only a regular file of the pod's evidence directory is delivered) · Analyser queries/models written for this audit · Open questions
