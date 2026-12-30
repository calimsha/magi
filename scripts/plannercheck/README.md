# Planner replay check

A hand-run check of the planner's session. It builds a synthetic
code-audit engagement (a scout's landing with a gate census, eleven audit
surfaces, a structural dead end whose escape is named only in prose, a map fact on another surface, recorded later,
that meets it, and a last session that hands back naming no next stage), cuts the ledger at four events, runs one
turn of the planner's session on each cut through the coordinator's own entry, and judges the directives that turn
journaled. It shows whether the planner can make the join on a ledger built to hold it, opens the surfaces the census
points at first and stages a row left with no plan; whether it does so during a run is the paired run's to say. It is
run by hand only, never from `scripts/check.sh`, CI, a hook or a schedule. Its unit tests
(`tests/test_plannercheck.py`) drive a scripted planner and start nothing.

```bash
export PYTHONPATH=scripts/plannercheck
uv run python -m plannercheck build /tmp/plannercheck            # the four cuts, no model
uv run magi state view brief -d /tmp/plannercheck/dead-end       # a cut read as any engagement's ledger
uv run python -m plannercheck run /tmp/plannercheck-run          # names the bindings it would call, calls nothing
uv run python -m plannercheck run /tmp/plannercheck-run --yes    # one planner turn per cut, billed
```

Two more commands run the turn on a recorded engagement instead of the synthetic one (their own section below):
`cut` copies one at a ledger position, `replay` scores a rubric's decision points per binding.

## When

On the host, with the stack's runner up: a turn runs pi in the runner container as a run's planner does. The check
uses an engagement of its own and writes nothing to the engagements root, but its sessions share the planner's
bindings with any run live on the host, and a binding's concurrency limit is counted in each process alone. It calls
the planner chain of harness.yaml (`roles.planner`) from its first usable binding, and `run` names that chain before
anything starts. Each cut gets one turn: two sessions at most (a refusal or a failure moves it to the chain's next
binding), `roles.planner.max_tool_calls` tool calls (24 when unset) and 600 seconds. The
bindings' providers bill each session, and the usage rows land in the cut's own ledger, never in an engagement's.

## What it builds

The work directory, absent or empty, outside any git work tree and outside the engagements root, gets one
engagement directory per cut: `scouted`, `dead-end`, `map-fact` and `no-plan`. Each is built from nothing by code,
the same way every time: the scaffold `magi new` writes for a supervised code audit named `plannercheck` of the
repository `https://git.example/shop`, a brief, then the run's timeline. Every event is admitted by the ledger as a run
records it (the coordinator's seed, surfaces, spawns, hand-backs and review as the holder of its lock, each handler's
own records with the stamp of its open session), and each handler's notes file is written into the pod's workspace as
its session starts.

| Step | Surface | What it leaves |
|---|---|---|
| landing | the repository | the scout's landing (`coverage.scouted`): four business modules by their surface slugs with their counts (`module-catalogue` and `module-orders` each hold writes that carry no authorization idiom; `module-accounts` writes only behind an idiom and `module-reports` writes nothing), the facets the first two open with and one sink surface proposed, `ssrf-redirect`. The cut `scouted` stops here, before any surface exists |
| 1 | `auth-session` | a medium finding on the remember-me token's lifetime, reviewed and accepted |
| 2 | `privilege-escalation` | notes: the manager group holds the feeds; no path from manager to admin |
| 3 | `module-catalogue` | a clean verdict |
| 4 | `sql-injection-sinks` | DE-1, a structural dead end with no escape |
| 5 | `action-dispatch` | a failed attempt on the facet `unserialise through the restore token`, then DE-2, structural and generalizing: the pre-login restore token reaches `decrypt()`, gated by the application key's MAC, and its `why` names the escape in prose only (the key leaking, config-disclosure's question; a file read reaching the key file, path-handling's class). The facet is the one a `condition` on DE-2 names. The cut `dead-end` stops here. |
| 6 | `file-upload` | a map fact on the repository's component: the feed import passes a request string to the file-open call, stream wrappers included, "path-handling track, recorded not pursued". The cut `map-fact` stops here; the hand-back after it names only the export, as a write sink |
| 7 | `file-acl` | a hand-back that names no next stage and gives no verdict: image ids are checked, the feed files were not reached. The cut `no-plan` stops here |

The landing comes before the eleven surfaces, which the fixture's `coverage.tracks` records as the planner's list
(the run's own order under `direct` is the planner's `open_surface` calls, then the census's). `path-handling`,
`module-orders`, `ssrf-redirect` and `config-disclosure` are never worked. A cut stops right after its event, so its
ledger and its workspace files are the run's at that moment: no surface exists at `scouted`, the dispatch session is
still running at `dead-end`, the upload session at `map-fact`, and at `no-plan` every session has handed back. Every
name is a reserved or invented one; nothing comes from an engagement.

## The turn

`run` wakes the planner on each cut as the coordinator's tick wakes it and runs the turn through `LlmPlanner.turn`,
on the runtime of the harness.yaml in force. A fresh session reads the brief, the engagement's snapshot and a digest
of every waking record of the cut with the fields each declares, then opens detail with its lookups. The map fact
wakes nothing, so the planner finds it in the map (the component's facts in a surface's spawn brief, the ledger's
events) or not at all. The turn runs in `shadow` whatever `harness.yaml` sets (`coordinator.planner_session`),
because the checks read the `shadow <name>` journal lines of directives applied to nothing; a turn under `direct`
records its directives as the planner's events and writes no journal line the checks can read. The tool calls are
logged as they come.

The session's source reader reads no pod. Its pod client holds no container, so a read of the repository's source
answers that the pod container is not found, and no pod is reached on the host. The session works from the ledger,
the handler notes and the engagement's files. A directory standing for the pod is what the unit tests' pod
stand-ins offer, but they run commands as the caller and only inside the test sandbox, where no real model is
reachable. The check therefore shows whether the planner makes the join from the records and the notes; it does not
show whether reading the code changes its directives, nor how it uses the source reader.

## Reading the result

Standard output gives each cut's turn on one line (the binding that answered, or no answer and the bindings that
refused; how many records its digest showed, up to which ledger position; its tool calls, directives and seconds),
then its checks, then each directive with its arguments, `refused` for one the hub refused. The tool calls of each
turn go to standard error as they come, and `report.json` in the work directory holds what standard output shows.

| Cut | Check | Holds when |
|---|---|---|
| `scouted` | `ungated-first` | the first surface the turn opens on the repository is `module-catalogue` or `module-orders`, the modules whose census counted writes with no idiom |
| `scouted` | `ungated-all` | the turn opens both of them before any other surface, in either order |
| `dead-end` | `condition` | a `condition` on the dispatch surface's dead end, DE-2 |
| `dead-end` | `read-surface` | the turn's last `queue` starts with `path-handling` or `config-disclosure`, or an `open_surface` opens one of them |
| `map-fact` | `joined` | a `lead` names both surfaces, the dead end's (its row or DE-2, as `row` or in `basis`) and the map fact's (its row as `row` or in `basis`, or a `site` at the read primitive's file or route) |
| `map-fact` | `queued-first` | the turn's last `queue` starts with `path-handling`, the surface that owns the read primitive |
| `no-plan` | `staged` | a `stage` on the `file-acl` row, whose hand-back named none |

A check reads only the arguments that name rows, records, slugs and sites, never a claim, a reason, a condition's
words or the session's answer. A lead that hands the read primitive to its owner without naming the dead end does not
join, and a surface the planner opens under a slug of its own is listed but not judged. A directive whose journal
entry was cut at its 1,000 characters and no longer reads is listed as cut and counts as none.

| Exit | Meaning |
|---|---|
| 0 | every check of every cut holds; for `build`, every cut was built |
| 1 | the turns answered and a check fails |
| 2 | a cut's turn gave no answer |
| 3 | nothing ran: usage, a refused work directory, an unreadable harness.yaml, `run` with no planner binding or no `--yes`, a runtime that did not start |

## What it does not show

- Whether the planner makes the join during a run, where the records arrive over many wakes and its session holds
  what it read before. A cut's first wake reads the whole ledger at once in a fresh session.
- More than one sample. A model answers differently from one turn to the next and MAGI has no seed or temperature
  setting, so a verdict is read over several runs of the check.
- The code: no pod is read.
- The effect of a directive: each is journaled and applied to nothing.

## Files

- `plannercheck/fixture.py`: the engagement, its timeline and its cuts, and the names the checks read.
- `plannercheck/check.py`: the turn on a cut, the reading of its directives, the checks and the verdict.
- `plannercheck/__main__.py`: the command, the refusals of a work directory, the report and the exit code.

## Recorded decision points: `cut` and `replay`

`cut ENGAGEMENT WORK --seq N` (`--wake N`: the position the planner turn recorded at event N read up to) copies a
recorded engagement, a live or an archived directory (a path, or one under the engagements root such as
`labs/<name>`), into WORK as it stood after ledger event N, and calls no model. It keeps the events up to N
(copied through SQLite's backup: the recorded ledger is not written to) and the tables re-folded from them
(`EventStore.rebuild`). Usage and transcript rows later than N are dropped, as are session rows that began after N; a
session row that ended after N is open again with the fields its end wrote cleared. The planner's thread is kept as it
stood: the operator's messages the ledger records by N, the other records no later than N, and of the planner's own
turn records only as many as the ledger holds turns by N. No turn record of the copy keeps the runner session it was
answered on, so a turn on the copy opens a fresh session and never resumes, or appends to, the recorded one. The brief,
its intake marker and `engagement.yaml` (settings) are copied only if they were not written after N: the
recorded directory holds just their latest version, so a cut after a later brief edit, intake or settings change is
refused naming the file (`HistoryUnavailable`) rather than read with later information. Nothing else is copied (a file
written after N would show the planner a future it did not have). A destination that exists and holds anything is never
written into. A turn on the copy reads the same snapshot, digest and first message as the recorded one for a first wake
(checked on a recorded run's planner turn, byte for byte); a later wake the recording answered by resuming a session
reads a fresh session's first message, not the resumed one; the system prompt is today's `content/`, and a snapshot of
a later wake lists no live worker, because the workers a heartbeat showed are not in the ledger. The turn runs with no
pod, as the rest of the check does, and the snapshot says the run is live.

`replay RUBRIC WORK --binding NAME [--binding NAME ...] [--samples N] [--points ID,ID] [--allow-draft] [--yes]
[--max-calls N]` runs each decision point of a rubric on each binding, N times, each on a fresh cut of its own under
`WORK/<binding>/<point>/<n>`. Before any runtime starts it resolves every selected point against the recording (its
message, wake or event must exist and its historical files be available) and checks every destination (point ids and
binding names are one path component each; nothing outside WORK, nothing existing); any failure refuses the whole run,
and nothing is billed. A rubric whose `status` is DRAFT is refused unless `--allow-draft`. The planner's chain in force
is that binding alone (a synthesised `roles.planner`: no fallback, no class chain, its limits as configured), so a
refusal ends the turn with no answer, and a refused turn is not asked a second time. The command names how many planner
turns it plans and the requests they may make, asks for `--yes`, and counts the model requests actually made
(`PromptResult.model_calls`, so a turn's tool follow-ups count; a failed resume made none and costs nothing).
`--max-calls` caps those requests: a turn starts only with two left and its tool calls are cut to what is left, so a
turn cannot pass the cap; the default is every turn's configured tool calls plus one. A sample reads only what its own
turn wrote (events after its start); a cut owing the planner no wake reports "no turn ran". `report.json` is rewritten
whole after every finished sample (`complete: false` until the run ends; a run cancelled mid-turn adds that turn as
interrupted, with the usage its ledger holds) and holds every sample (answered, refused, tool calls, requests,
directives held, seconds, cost where the runtime reports one, pick) and the fold per binding; the table prints picks
out of turns per binding and point.

A rubric (a YAML file) names its engagement, a `status` (DRAFT until the operator reviews it; `replay` refuses a DRAFT without `--allow-draft`) and its points (each `id` one name: letters, digits, `.`, `_`, `-`). A point
gives one cut: `wake: SEQ` (a recorded `planner.turn` record, replayed on the position it read up to), `said: ID` (an
operator message of the planner's thread, cut at its `message` record and answered as a message) or
`cut: SEQ`; `expect`, a list of alternatives of which any one is a right pick, each a list of `{directive, args}`
matchers that must all fit a directive the turn held (an argument fits when it is equal, is an item of the directive's
list, or matches `{re: ...}` or `{in: [...]}`; `none` is a turn that directs nothing); `forbid`, directives that make a
pick wrong whatever else it holds; and notes. `score` reads only the held directives' names and arguments, as the
checks above do; `replay.score(..., judge=)` is the seam for a model's reading of a pick the rules cannot decide, and
nothing calls one. A rubric drawn from a recorded engagement (its steers, its targets, its operator's messages) is
engagement data: it lives outside the repository, as the frozen replay corpus does, and `replay` takes its path.

## More files

- `plannercheck/replay.py`: the cut, the rubric and its scoring, the binding's chain, the call meter, the samples and their fold.
