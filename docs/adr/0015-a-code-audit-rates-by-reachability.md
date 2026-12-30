---
status: accepted
---

# On a code audit a finding's severity comes from its code path and reachability; a reproduction raises confidence, never gates severity

An audit reads source code that it often cannot build or run. A rule that asks for a runtime proof would keep the
worst flaws at a middling severity for want of a running copy.

## Decision

In the kind of work `code-audit` a finding stands on its path: the sink, the way from an entry point to it, and what
authentication lies on that way. Its severity is its impact weighed by its reachability. A path open before login
raises it. A path behind an appointed role, or in a feature that is off by default, caps it.

A local reproduction raises the confidence in the finding, and its absence lowers no severity. The report says of each
finding whether it was reproduced on the real path, on a stand-in or not at all.

The reviewer's verdict may carry the severity he rates.

## Considered options

- A runtime proof required for High and above: an audit that cannot build the tree would report nothing above Medium.
- The reviewer unchanged and only the author told that no runtime proof is expected: the review would still ask for
  one.
- Severity from the path, reproduction as confidence: chosen.

## Consequences

A report may rate a finding Critical from the source alone.

A code audit asks for no proof before a high rating is recorded, and an engagement may set `roe.proof_floor`. A
repository in another kind of work keeps that work's rule.
