---
status: accepted
---

# The addresses of one machine are one host

A server with two network cards, a firewall with a leg in every segment and a container on three networks answer on several
addresses each. The map keys a host by its address. Taken as it stands, one machine becomes several targets, and each is worked
from the start as if nothing were known about it.

## Decision

**A host's record holds its addresses.** A session that reads the interfaces of a machine records them in the field `addresses`
of that host. They are kept beside the map in the state, since the admission of a lead and the ranking of the rows read the
state alone. No text of a fact is read for them.

**The first record that lists an address counts.** The host it names holds the address, and one reader answers for all who ask
(`state/placement.py`, `holder`). A row that is named by the address comes before the holder.

**Such an address becomes no target by itself.** While the host that holds it is a target, or becomes one by itself, neither the
map, the hosts of a range nor the gate policy makes a row of the address. What is seen there is work of the host's row, and a
lead that names the address is owed by that row. Where the host can have no row, the address is placed like any other.

**A session's word is enough, and the operator can undo it.** The journal says which address was held back, for which host and
on whose record. His promotion makes the address a target.

**Nothing that exists is moved.** Two rows that stand when a record joins them both stay, with their leads and findings. From
then on a flaw of the machine is one finding, whichever address it is shown on.

## Considered options

- The addresses read from the wording of facts: no worker is told the spelling the reader knows, so most were missed.
- A registered fact with a closed shape: the value stays a text, and the readers that hold the state alone cannot ask it.
- A checked proof for each address: it shows that the address was printed, and the address of another machine is printed on the
  same screen.
- A shared hostname or container name as the sign of one machine: several machines share one behind a load balancer.
- Two rows folded into one once they are joined: sessions, leads and accounts would move while they are at work.

## Consequences

It helps once a session was inside the machine. Until then each address is a host of its own.

A wrong record keeps another machine in scope from being a target until the operator promotes it. A port that one service opens
on every interface has its steps once for each address scanned.

An address that two machines list, such as one that a failover pair shares, is the first one's. No record takes an address off a
host again.

[Mapped hosts](../architecture/gates.md#mapped-hosts) tells how the hosts of the map become targets.
