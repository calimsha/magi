---
status: accepted
---

# A pod path is trusted by its root's own policy, not by one shared check

Many places decide whether a path may be read, written or run in. They look alike, and an architecture review will
want to merge them. They answer different questions, because a path under one root is trusted for other reasons than a
path under another.

## Decision

Each *root*, the directory a path must stay under, has its own policy, checked on the side that holds the files. These
are the main ones.

| Root | What is trusted |
|---|---|
| the pod's workspace, a file read or written | a regular file below it, with no link at the file nor on the way |
| the pod's workspace, a directory a command runs in | a directory below it. A link that stays inside is allowed, since workers make them |
| `evidence/` and `jobs/`, for a proof | a regular file below them, with no link |
| the audited repository's checkout | a file inside a checkout that lies in the workspace, with no link |
| `loot/pocs/<CVE>`, where exploit code is stored | neither that directory nor the destination is a link, and the destination stays inside |
| the engagement's `workspace/` and `vpn/` on the host | what the path resolves to lies inside |
| the engagement directory, for the planner's reads | no link, and never `creds/`, `vpn/` or `artifacts/` |

The checks that need a file's content share one reader, which follows no link. Those that resolve a path first share
only the comparison, whether the resolved path lies under a root. What else a check asks is its own.

A check that only classifies what a command names, such as the files a line runs, follows links as the shell would.

## Considered options

- One helper with two named policies: each caller would still pass its root and its refusal, and the shared name would
  hide that the roots differ.
- The strictest rule for every root: it would refuse links that workers rightly make.
- One policy per root: chosen.

## Consequences

A new root states its policy here and in `docs/security.md`.

A path may be swapped between the check that resolves it and the command that uses it. That is a stated limit of the
pod-side checks that resolve a path first.
