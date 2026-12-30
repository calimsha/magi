---
status: accepted
---

# A declared step may name a pipeline the harness runs, and the run's end closes it

Much of a host's recon is the same sequence of commands every time: a port scan, a crawl, one harmless value sent to
each input. A session that types them pays for it in model turns, chooses other parameters than the last one and may
stop before it records anything.

## Decision

A checklist step may name a pipeline. While the run is working and the row takes work, the coordinator's driver runs
the pipeline of each such open step on the step's subject: the row, one of its ports or a seed (ADR-0036). A
pipeline's file says which others it waits for.

**The run answers the step, and no session records an answer for it.** A step about a host is closed when the run
ended well and left its table. A step that asks for names is not, while a line of the table says that one differs: a
session answers it. When the run failed past its retries, was refused or had nothing to run on, the step
stays open and a session answers it. A step about a seed is closed when the run is over, however it ended. After a
failure or a refusal it has no result.

**The recon comes before the sessions.** While a run of the recon phase is due, no session of the row's own starts,
except beside a pipeline marked as running aside or one that waits for its gate.

The operator can reopen a step. On a seed the pipeline is then run again. On a host the step is left to a session,
which sees the earlier run.

## Considered options

- The scout starts the pipelines: an ended session loses the run, and a port found after the scout gets none.
- The run records an answer when it ends: a step opened after that would miss it.
- A check that refuses a scan typed by hand: it cannot tell a repetition from the narrow scan a lead needs.
- A second runner for these pipelines: two ways to start, bound and follow a job.
- Pipelines tied to kinds of subject in code: what a row owes would be decided in two places.
- A scout between a host's runs and its handler: it would read what the handler reads next.
- The keyed sources left to a scout: on a list of named hosts no scout of a stage exists to start them, and on a range
  whether the operator's key was used would rest on a session.
- A command that starts them: the settings already say that he wants them.

## Consequences

The closed step of a host says that the run ended and what its table counts. It does not say that the table is
complete.

A step cannot name a pipeline that logs in with an account, which a handler starts itself. A step may name one that tries
default credentials. Where the scan policy allows it at all, that run waits for the operator's approval.

A step may name one that asks a third party with a key of the operator's. It opens only where a setting of his asks for
that source, so what the run spends there is his choice, made once for every seed of the engagement.

A port found late opens its own step and its own run.
