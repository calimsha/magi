---
status: accepted
---

# The census pipelines are started, waited on and ingested by the harness, not by a session

A *pipeline* is a batch of fixed commands over an input the harness builds (ADR-0032). Starting one, waiting an hour
for it and reading its output takes no judgement. A session that does it is paid for waiting, and when the session
ends early the run loses its record.

## Decision

The coordinator runs the pipelines that a row's steps name (ADR-0056). Its *driver* starts each once the pipelines it
follows are over, waits for the job, records the run's end and ingests its output. No model session takes part.

A restart loses no run. The driver takes up a job the pod still runs, ingests one that ended well meanwhile, and
starts a failed one again while its retries last.

Judgement comes after. No session of a row starts before the runs its recon steps ask for are over, except those a
pipeline's file marks as running aside. The scouts that read a seed's hosts wait for the runs of all its steps, but
not for one marked as running aside or one whose gate the operator has yet to answer.

A pipeline that tries default credentials waits for the operator where the scan policy allows it at all. The driver
opens its gate, and starts it only once he approves.

## Considered options

- The scout starts and waits: a retirement or a turn limit of the session loses the run.
- One run at a time per row: a row would wait for the sum of its scans, most of which need nothing of each other.
- A record of the planner's that says what a seed runs: a second answer to what a row owes (ADR-0058).

## Consequences

A long scan delays its own seed's scout. It delays another's only by the place and the share of the rate it takes.

The driver ends a job that runs too long or writes nothing for too long.

The number of runs the driver has at once is bounded by `budgets.max_concurrent_handlers`, over all rows. Without
`roe.rate_limit_rps` the runs share no limit on their rate, and a target may see several scans at once. With it they
share a part of it (ADR-0060).

A session cannot start a pipeline that a step of its row names. A scout can start a seed's others, and a handler the
ones that log in with an account.
