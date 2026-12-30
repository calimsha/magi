---
status: accepted
---

# Under `inventory` a host is a target once promoted, the named hosts are one seed, and `recon` makes no target

A client may hand over a list of hundreds of host names. If a name in the scope made a target, such a list would start
hundreds of scans and handlers with nothing to say which host comes first. The operator wants the whole list looked at
and reported, and nothing tested before the client agrees.

## Decision

**Under `admission: inventory` a host is a target once it is promoted, however it came into the scope.** Under `map`,
a host the scope names is a target.

**The named hosts are one seed**, the row `+hosts`. No handler works it. A wildcard or a range beside them keeps a
seed of its own.

**The seed is swept and then read.** The harness runs the steps the row holds (ADR-0058), and scouts read the hosts in
parts. The row closes when its steps are over, no host is left to read and no gate of its own is pending. A scout's
stage that keeps failing holds the row for the operator.

**`roe.depth` says how far the run goes.** Under `recon` no handler, helper or research session starts and no target
is made, whoever asks. Pipelines meant for testing wait too. `recon` can be set only together with `admission:
inventory`. An external surface on a client's or a program's target is under `recon` until the operator sets
`testing`.

## Considered options

- A list as a scope entry of its own kind: every reader of the scope would have to know it, and its file would stand
  beside `engagement.yaml`. The import writes one entry per host.
- Named hosts as targets with no sessions allowed: each would still have its scans and its scout, in no order.
- A special case for imported lists: two rules for one question.
- Only the handler refused under `recon`: a promoted host would still be scanned as a target.
- Sessions that drive the census: a turn limit would leave a run unmade (ADR-0036).

## Consequences

A recon run ends at its checkpoint and can deliver the inventory alone. Set to `testing`, the same ledger goes on from
what the recon recorded.

A pentest with a range beside named hosts takes `inventory` by default, and its named hosts then wait for a promotion
as well. `admission: map` works them at once.
