---
status: accepted
---

# An inventory is held apart from coverage, and a row under `admission: inventory` is a promotion

A top domain or a network can hold hundreds of hosts. If each host a scout found became a target at once, the run
would test systems nobody had looked at, some of them another company's.

## Decision

**The inventory is a list of its own in the ledger.** It holds names and addresses, each with its owner as far as
known, the evidence for that, whether it answers and what it serves. Nothing in it is a target. Workers, the parsers
of tool output and the coordinator write to it.

**`admission` says how a host becomes a target.** Under `map`, every host recorded inside a range, whenever it
is, and every name a scout maps inside a wildcard becomes a coverage row, up to a cap, and a gate holds the rest. Under `inventory`, the range or wildcard stays one
row, its *seed*, and a host gets a row that handlers work only by a *promotion*. The kind of work may name the
setting, and `engagement.yaml` overrides it. Where neither does, a scope with a wildcard or a network of more than one
address is admitted by its inventory. A `ctf` and a code audit always go by the map.

**A promotion adds no scope.** It is refused for a host the scope excludes or does not cover, for a host that is only
a way to log in, for a target that exists already and for any host under `roe.depth: recon` (ADR-0061). The operator
promotes with a command. The planner can only ask for it, by a card or by a `promote` gate. On a client's or a
program's target that gate waits for the operator. In an unattended run `roe.auto_approve` can approve it, once he has
approved the checkpoint of ADR-0038.

The ledger itself refuses a handler on a seed's row, whoever asks.

## Considered options

- An external surface as the only kind of work with an inventory: a pentest's wide scope needs one as well.
- A mark on the hosts of the map: it would hold neither owner nor evidence, and hundreds of hosts would hide the real
  ones.
- Files in the pod: no reader could order them or promote from them.
- A method in the skills alone: the coordinator would still turn every name it finds into a row.
- A rank given by a worker or the planner: a misled one would choose the targets.
- The planner promotes on its own: a misled planner would start tests of hosts nobody approved.

## Consequences

An inventory of any size adds no rows. One promotion takes at most 30 hosts.

A name covered by a scoped wildcard can be promoted even when the server behind it is not the client's. Taking over
such a name is a state change, and the gates decide it.

ADR-0032 says how the hosts are ordered, ADR-0038 how such a run ends, and ADR-0061 what the setting means for hosts
the scope names.
