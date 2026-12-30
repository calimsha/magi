
# Code Audit Flagged Actions & Severity Framing

Scope/ROE and severity caveats: see `code-audit-methodology`.

The spine's boundary on where a proof is taken applies throughout.

## Actions worth flagging before running

- **Disclosure.** A report to a vendor's `security@`, a bounty filing or a public issue is outward-facing and
  irreversible: explicit sign-off before it goes, in every mode.
- **Standing up an instance** that binds a port, runs a database or pulls container images: a local state
  change worth a heads-up.
- **A long analyser run** (`codeql database create`, whole-tree `semgrep`): run as jobs (`job_start`, then
  `job_wait`) with output to a file under `/workspace/` (`rules/core.md` §4).
- **Anything that writes to the repo you are auditing** (a branch, a commit, a PR). Auditing is read-only; if a
  PoC needs a modified tree, work in a worktree or a copy.
- **Verified secret-scanning** (`trufflehog --results=verified` authenticates): see `references/secrets-history.md`.

## Severity framing

- **Severity follows the path and its reachability; a reproduction marks the finding verified**
  (`roles/reviewer.md` "Code audit"). A sink reachable only by an administrator is a hardening observation in
  most programs. Take the entry point's auth level from the framework's declaration and confirm it at
  runtime.
- **The affected-version matrix is part of the severity claim.** Its rows are the branches in scope (the
  audited commit alone unless the rules of engagement or a standing order name others), each verified at runtime.
- **Check the program's exclusions before scoring.** A well-traced finding in an excluded category (missing
  rate limiting, self-XSS, best-practice hardening) is an observation, not a submission.
- Score the vuln class with its own skill's rubric (`web-injection-sqli`, `web-authz`, ...).
- The shared tier definitions, floor, marginal-capability caps and the acceptance checklist are
  `skill_ref('web-methodology', 'severity')`; the path/reachability rules above and this file's caps narrow them for
  an audit.
