---
status: accepted
---

# Derived data is a projection maintained by the write path: the snapshot is lent, the log is replayed, not queried

Readers need more than the ledger's state: the history of a gate, the rows a credential serves, the names of a host.
Computed at every read from the whole state or the whole log, each of these costs more as the engagement grows. A
pass, which runs every few seconds, would pay for all of them.

## Decision

**Derived data is kept by the write.** A *projection* is a structure derived from the ledger. It is declared once,
with what it reads, how an event updates it and how it is rebuilt from the ledger. The write that changes its inputs
updates it. The rebuild is the reference.

**The state is lent, not copied.** A reader borrows the state read-only at one position of the ledger, and a reader
that tries to change it fails. The sections that hold rows have a version each, so a result kept in memory lasts until
one it reads moves.

**The log is for replay.** A path that runs often takes its history from a projection. Where it does read the log, the
read is bounded, and a test names each such walk with its bound.

**A pass does again only what moved.** A step of the coordinator's pass can declare what it reads, and is then left
out while none of that changed and no time it named has come.

**A pass over the whole ledger finds what was missed.** At a set interval every step reads all of the ledger again. The
scan of the checklists, which costs the most, does it in slices: each pass that follows reads a few rows, and a row that
changes meanwhile is read as any change is. So a worker's call waits for a slice and not for all rows. The next pass
begins early enough that its slices come to every row within five minutes, even to one added just after this pass began.
The first such pass of a run and the one its end asks for go in no slices, and a run ends only once one of these wrote
nothing at the present head of the ledger.

**Growth is tested by counting work.** The tests run the frequent paths on a small and a larger ledger and count what
they do, such as statements and rebuilds. A count does not depend on the machine's load.

## Considered options

- A cache at each slow spot: each is a second home of a derived structure, with a rule of its own for when it is
  stale.
- A second database fed after the write: a guard could then act on a state behind the ledger.
- The copy of the state made cheaper: it would still grow with the engagement.
- Projections kept by the write: chosen.
- The whole ledger read in one pass each time: while it goes on every worker's call waits, longer with each row.

## Consequences

A projection reads nothing the ledger does not hold: no clock, no file of the pod, no setting.

A write costs more with each projection it moves. `magi state verify` compares the stored projections with a rebuild.

`docs/architecture/ledger.md` tells the projections and `tests/scale/README.md` what still grows.
