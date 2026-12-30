---
status: accepted
---

# A large range is worked as a funnel: tools sweep it, one list orders its hosts, handlers take what stands first

Of the thousands of names and addresses in a wide scope a few dozen deserve a tester's time. A handler for each live
host costs in proportion to the hosts, and the budget ends before the interesting ones are reached. A sweep typed by a
session is no better: one wrong option can fill the inventory with hosts that do not exist.

## Decision

```mermaid
flowchart LR
  S1[Discovery<br/>pipelines] --> S2[Census<br/>pipelines]
  S2 --> S3[One list of hosts]
  S3 --> S4[Promotion]
  S4 --> S5[Deep work<br/>handlers]
```

**Tools sweep.** A *pipeline* is a batch of fixed commands in `content/pipelines/`. The harness builds its input from
the ledger under the scope check and holds it to the rates and policies of `roe.scan`, which are the target owner's
unless the engagement sets its own. What a run finds is an observation. No pipeline records a finding.

**One list orders the hosts.** The harness computes it when it is read, from what the runs recorded and the hosts the
operator marked as the client's first. `content/rank.yaml` names the signals, in order, each with the sentence a
reader sees. A host stands at its best signal, then by how many others it shows. No worker and no planner sets a place
in the list, and the order is not a score.

**Hosts that look alike are a cluster**, promoted as one row for the first of them. The handler proves a flaw there
and confirms it on each sibling with the same harmless check. One finding names those it confirmed.

**Scouts read, handlers work.** The hosts of a seed that are due a reading are cut into parts in the order of the
list, and a scout reads each part. A host that showed nothing is not due one. Handlers work what is promoted from the
list (ADR-0031), from outside first, as an attacker without an account would.

**Default credentials wait for the operator.** A client's and a program's scan policy leaves them out unless
`roe.scan` says otherwise. Where the policy is `gated`, a pipeline that tries them opens a `pipeline` gate for its
seed, which no setting can approve in advance. It sends an endpoint only the default logins of its own product. On a
client's and a program's target it tries one account name at one service at most twice, since accounts often lock at the
third failure; a lab's and the operator's own have no such bound, which is the target owner's to set. The gate shows the
numbers counted for its run, and holds nothing but that run.

## Considered options

- More handlers at once: the cost still grows with the hosts.
- Scanners alone: they do not find flaws of logic or chains.
- Better prompts for the scouts: they still chose lists far too long and options that spoiled the inventory.
- A weighted score: it says neither why a host stands where it does nor what to change. Nobody had measured the
  weights.
- The tools' severities as the order: nearly every host has a weak setting, and all would stand alike.
- A stated version or the kind of host as a signal: it says what a flaw would cost, not where one is likely. Both are
  labels to filter by.
- An order by the planner, or by what a session records of a host: a misled one would set it.
- A limit on the number of addresses or live hosts below which each host becomes a target: nobody knows the number
  before the discovery, and one decision would have two paths.
- One scout for a whole list: it reaches its limits before the end.
- Default logins typed by the handler: no record, no rate and no list the operator can read.

## Consequences

Changing the order means moving a line in a file. A signal the file does not name raises no host.

A seed closes once its steps are over, no host is due to be read and no gate of its own is pending.

A pipeline that no step of a row names is a scout's to start, as on a range that is split into its hosts, but a
handler's when it logs in with an account.

`docs/architecture/scope.md` tells the admission of hosts, `docs/architecture/run.md` how the pipelines run.
