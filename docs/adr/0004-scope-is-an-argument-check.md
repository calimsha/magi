---
status: superseded by ADR-0065
---

# Scope is enforced by checking what a tool call names, not by filtering the pod's network

The client allows work on certain names, addresses, URLs and repositories. A network sees none of these as such. It
sees packets to addresses, many of which serve several customers at once. What a worker means to contact stands in the
command it writes.

## Decision

The pod's network is not filtered. Before a command runs, MAGI reads the destinations it contacts and decides each
against the engagement's scope, the operator's decisions and the rule for hosts nobody declared. ADR-0040 says what a
contact is. Scripts a worker writes, the files a line runs and lines typed into a session are read too. A compiled
program is not.

The check is built against mistakes (ADR-0026): a tool aimed at the wrong place, also by a model that a page misled.
It reads the forms of ordinary work. A line that hides, encodes or computes its destination is a trick, and a trick is
a known limit.

## Considered options

- A firewall on the pod that allows the scope's addresses: a list of addresses is not the scope. Shared addresses and
  encrypted names defeat it, and it looks like containment without being it.
- A proxy that reads the names of each connection: designed and not built. It needs the operator's decisions on where
  it stands and on opening encrypted traffic.
- The check hardened against every way to spell a command: a shell has more ways than a reader can list. Each one
  closed adds code and refuses ordinary lines.
- The check alone, built against mistakes: chosen.

## Consequences

An ordinary command that reaches a host outside the scope unseen is a bug, and so is an ordinary command refused. A
trick is recorded as a limit, and no rule is added for its sake alone. A rule that exists only for a trick may be
removed.

No document may call the check containment. A later network control would stand beneath it and not replace it.

A kind of work that contacts no target, such as OSINT, has no destination check.

`docs/architecture/scope.md` tells what is read and how it is decided, `docs/security.md` the known limits.
