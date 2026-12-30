---
status: accepted
---

# A coverage row is addressed by its names, through one resolver

A host is named in many places: a credential's targets, a finding, the map, a virtual host the scope ties to an
address, a scanner's output. Each place may use another of its names, and all must lead to the same coverage row.

## Decision

One module, `state/rows.py`, answers which row a name belongs to. A row goes by its scope item, by its host's and by
the names of the map hosts that are its own. A reader may add the scope's virtual hosts and the owners of addresses.
Where several rows fit, the module's order decides. A reader may leave out rows it does not want, such as child rows,
but it has no matching rule of its own.

## Considered options

- Each reader keeps its narrower rule, gathered in one function: the rules would still differ, now under one name.
- One relation, the union of what every reader matched: chosen.

## Consequences

A virtual host the scope ties to an address is a name of its own: what the map holds of that virtual host is not taken
for the address's row, unless it was recorded for that row.

The names a map host goes by are kept in an index. It is a projection, and a test compares it with its rebuild
(ADR-0034).

`docs/architecture/ledger.md` tells the order of the names.
