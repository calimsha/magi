---
status: accepted
---

# A run that admits by its inventory ends at the operator's checkpoint, never on its recon alone

Where targets come from an inventory (ADR-0031), the first rows only map the scope and close when they have. Every row
is then finished although nothing was tested. A run that simply closed out there would deliver a report of its recon
that nobody asked for.

## Decision

Such a run asks before it ends. Once all its rows are finished or the operator said `finish`, it opens the `inventory`
ask if hosts still await a promotion or the recon left something unseen. The operator decides it in every mode, and no
setting can approve it for him. An unattended run ends `paused` there, and an attended one waits.

Before he approves it, no promotion is automatic. A `promote` gate that the policy would approve waits for him as
well.

He goes on in one of two ways. To test some hosts he sets `roe.depth` to `testing` where it is `recon`, promotes them
and approves the ask: the run tests them and closes out once its goals are met. To deliver the recon alone he approves
it with nothing promoted. Under `recon` that also declares met the goals the ask shows with their records. If goals
are then still unmet and no row is left to work, the approval also runs his `finish`.

The approval stands for the engagement, and a later end asks no more. A denial means not yet, and the next end asks
again.

## Considered options

- The planner promotes and the run goes on by itself: an unattended run would test newly found hosts before the
  operator had read the inventory.
- The run's standstill ask first and this one after: two questions for one end, the first with nothing to offer a
  recon.
- The periodic `checkpoint` gate: the policy approves it in an unattended run.
- A `promote` gate as the checkpoint: `roe.auto_approve` can name that kind, and the checkpoint would then promote by
  itself.
- Promotions held only while the ask is open: one asked in the same pass that ends the last seed would slip through
  before it.
- Close out and let the debrief say what awaits: each restart would write that report again.

## Consequences

A run whose inventory holds nothing to promote, and whose recon left nothing, skips the ask.

An unattended run on a client's inventory needs the operator at least once between mapping and testing.

`docs/architecture/gates.md` tells what the ask shows.
