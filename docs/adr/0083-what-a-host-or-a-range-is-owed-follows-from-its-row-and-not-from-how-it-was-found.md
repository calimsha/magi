---
status: accepted
---

# What a host or a range is owed follows from its row, and not from how it was found

An engagement begins with a few targets and finds the rest. A range may be named in the scope, approved at a gate hours later or
lie behind a host that was just taken. A host may be on the map before the run begins, or be recorded by the last session of the
evening. What comes late is often what matters, and nothing about it is known yet.

## Decision

**A range has one writer.** The row of a network, of a wildcard or of the named hosts is made by the seeding of a scope entry. An
approval during the run is such a seeding, so the range owes its sweep and its scout as a declared one does. A promotion makes
hosts alone.

**A host inside an admitted range is a target.** Where the map makes the targets, the pass gives each host that the map holds in the
range a row of its own, whoever recorded it and however late. The range is its question, and it was answered. At most 256 come from
one range before the operator is asked, and what stands outside every range waits for a gate. A wildcard is split once, after its
scout, since a name is found by looking for names.

**No handler works a network.** Its row owes the sweep, then one scout for what the sweep misses, and closes as enumerated. Hosts
found later still get their rows. A scout that could not run, or that ended while the path there was down, closes nothing: the range
waits, at an ask or for the path, since nobody else would look. It stays open too while the operator is asked about the hosts past its
bound, and ends set aside where he leaves them out.

**The sweep looks for hosts and not for services.** It asks a short list of ports and then pings each address, so that a host with
none of these ports open is found too. The ping is held at 50 a second, which a tunnel bears.

**A target nobody has looked at goes before a lead, in every kind of work.** A lead was weighed against what is known, and the new
target is what is not. Inside a row the kind of work still says whether its leads come before its other steps. Above both stands
what the operator prioritised.

**The harness makes the first port scan where the kind of work names one.** A red team names the 1,000 most common ports of each
host. Its sessions begin on the result, and a service on another port is theirs to find.

**A scan that lost its way has not looked.** A scan through a tunnel that is down ends without an error and finds nothing, which
reads as a host with no open port. So no scan starts behind a path that is down, and one whose path went down under it is made again
once the path is up. What tells it is the record of the tunnel, which comes from the pod: each loss names the scans that were under
way, and those that ended since the path was last seen to stand. A session waits for that word before it starts on a result.

## Considered options

- A scout of its own for each range found late: a second way in, with an order and an end of its own.
- The hosts of a range split once, after its scout: a host found later has no row, no scan and no session, and its leads hang under
  the range.
- A question for each host recorded inside an admitted range: the operator answered it when he admitted the range.
- The ranges found late raised in the planner's queue: the queue orders within a class, and a model would have to see each one.
- A handler for a range, as for a host: it sweeps by hand what the harness sweeps, one session for a whole network.
- Another form of scan through a tunnel, one that connects: measured through a ligolo tunnel, a SYN scan finds the same ports.
- The ping at the rate of the port scan: from 200 a second on, a tunnel loses answers, and which ones changes from try to try.
- Every port scanned on each host of a red team: minutes a host, for ports that a session asks when it has a reason to.
- The route in the pod asked whether a path stands: an interface made beforehand keeps its routes after the tunnel's end.
- A scan repeated as long as its path fails: one that brings the tunnel down by itself would never stop.
- The end of a scan held back until the pod was asked: what it found would wait as well, and it is true either way.

## Consequences

More scans run, and a slot that a lead would have taken goes to a new host first. The slots, the scans' share of the request rate and
the 256 rows a range bound what a large one costs.

A host that one range holds under an address and another under a second one may have two rows until one of them records that it holds
both.

A sweep of a /16 takes more than two hours at 1,000 packets a second, and the range's scout waits for it. The hosts it finds are
recorded when it ends.

A range that is wider than the network of a tunnel does not lie behind it. Its scan goes on when the tunnel fails, and the addresses
behind it read as silent. A scan of a name or of a list of hosts is in the same place, since no tunnel carries a name.

A loss shorter than the time between two looks at the pod, 30 seconds, is seen only where another job took the tunnel's place.

`docs/architecture/scope.md` tells how targets are made, `stages.md` what a row is owed and what waits for a tunnel, and `tracks.md`
which row goes first.
