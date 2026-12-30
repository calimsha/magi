---
status: accepted
---

# The pipelines that run share the rate's half in parts

`roe.rate_limit_rps` says how many requests a second the engagement may send. One pipeline can use all it is given or,
on a target that answers slowly, far less. If only one ran at a time, that remainder would be wasted while other hosts
wait.

## Decision

Where that limit is set, the pipelines and the checks a scout starts hold at most half of it between them, and the
workers' own commands keep the rest. The half is given out in parts, one for each running job, fixed for as long as
the job lives. The tools' rate flags are capped at the part.

The driver divides the half by the number of runs it has in flight. A pipeline a session starts takes all of the half
that is free. No part is smaller than 5 requests a second. Below a limit of 20 the half is not divided, and one such
pipeline runs at a time. Below 2 none runs.

A pipeline whose tools take no rate flag needs the whole half. One held to the resolvers' own rate, such as a look-up
of names, holds no part.

## Considered options

- One pipeline at a time: simpler, and as fast on a target that answers at once. A slow target leaves its rate unused.
- No smallest part: eight runs under a limit of 20 would scan at about one request a second each.
- A smallest part, but the half always divided: a half of 8 would be given out as 5 and a useless 3.
- More parallel requests in one tool: it helps that tool alone.
- Parts resized as jobs come and go: a tool's flag cannot change once it runs.

## Consequences

Several hosts are ready at about the same time, each later than it would have been alone.

A run that waits counts among those in flight, so a part can be smaller than it had to be. A pipeline that needs the
whole half can wait long behind the others.

When the rate is lowered, the jobs already running keep their parts and may pass the new half until they end.

`docs/architecture/run.md` tells how a part is held and given back.
