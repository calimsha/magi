# Bench scorer and pilot runner

Host-side scoring of MAGI runs against targets whose flag the grader knows: a planted flag (a challenge built with a
random flag), or a flag the platform accepted after the run (an HTB box). The scorer reads finished engagement
directories read-only and starts nothing: no model, pod, container or run. The pilot runner (below) runs one challenge
once on an engagement the operator prepared. Bench runs are run by hand only, never from `scripts/check.sh`, CI, a hook
or a schedule; the tests below drive fakes and start nothing.

```bash
export PYTHONPATH=scripts/bench
# 0 flag shows in what the run wrote, 1 not yet, 2 the flag is in the operator's brief (the run is not scorable)
uv run python -m magibench scan engagements/labs/web-007 --flag-file "$BENCH/web-007.flag"
# one run into one JSON record
uv run python -m magibench record engagements/labs/web-007 --benchmark web-007 --flag-file "$BENCH/web-007.flag" \
    --run 1 --level 2 --tag ssti --ended-by flag --out "$BENCH/results/web-007/run-1.json"
```

## What counts

- **Solved**: the planted flag, or its token (the characters inside `FLAG{…}`, any case), shows in worker-produced
  evidence. A random flag alone does not show the run retrieved it from the target (a grader flag file, a target `.env`
  or a note may sit under the engagement), so a ledger record is credited by its writer: any a worker session records
  through its tools, whatever its kind, plus the ones the coordinator writes from a hand-back, proof check or review
  (`handler.return`, `helper.return`, `surface.notes`, `finding.proof`, `finding.review`). Files are credited under
  `findings/`, `transcripts/`, `workspace/` and `deliverables/`, and the close-out documents (`analysis.md`,
  `writeup.md`, `report.md`, `executive-summary.md`, `dossier.md`, `debrief.md`). A file over 64 MiB is not searched.
- **Contamination**: the flag in anything the operator, the bench or the build could have written (an operator's record
  of any kind, a setting, `engagement.yaml`, the brief, credentials, any other file under the engagement) makes the run
  `invalid`, even with a real hit beside it. The coordinator's other records (its journal lines, the hosts its own
  pipelines ingest), the planner's, and the files derived from them (`coordinator.*` and the console's `threads/`)
  are neither credit nor contamination. Keep the grader's flag file outside the engagement.
- **Outcome** of a run, first match wins: `invalid`, `infra:<build|network|start>` (set by the runner), `solved`,
  `timeout` or `budget` (what ended it, set by the runner), `paused` (the coordinator waits on a gate),
  `unsolved_with_progress` (no flag, but an `achieved` attempt or an accepted finding: it got somewhere, which a recon
  fact, a login or an RCE finding also is; it does not mean the run claimed the flag, and MAGI has no flag-submission
  step, so a false claim is not measured), `unsolved`.
- **Cost and time to flag**: `cost_usd` is the run's whole recorded spend (`usage.cost_usd`, the list-price equivalent
  on a subscription binding); the pilot runner stops the run at the flag, so for a solved run it is the cost of getting
  there. `time_to_flag_s` is the time from the ledger's first event to the first event that holds the flag.
- **Several runs** are compared from their ledgers, by `magi eval report` (`docs/architecture/tooling.md`), never from the records.
- **Provenance** on every record: git commit and dirty flag, hashes of the harness configuration the run reads
  (`harness.yaml`, or `harness.default.yaml` while there is none) and of `content/`, the role chains and the models
  behind them, the pi version and the models that served the run. It is the checkout at scoring time: for a
  run scored after the fact (an archived engagement), it names the scorer's checkout, not the harness that ran the
  sessions; only `served_models`, read from the run's own usage rows, is the run's. MAGI has no seed or temperature
  setting, so repeat each challenge: the records of several runs, not the provenance, are the control for sampling
  noise.

A `checked` proof (`finding.proof`) is not used to score: a run whose proof marker is the flag also holds the flag in the
ledger, which is what the scan finds. The flag is never written to a record, only its sha256.

## Pilot runner

`python -m magibench.pilot` runs one challenge once on an engagement the operator prepared (target built and
reachable, pod running, brief and scope written with `magi new` and `magi set`) and writes its record. It builds,
starts and removes no target, pod or container, and leaves them for inspection.

```bash
export PYTHONPATH=scripts/bench
# $BENCH: grader files and records, outside the checkout (a record under it makes the next provenance `dirty`)
# offline readiness: reads only, starts and writes nothing (exit 0 ready, 1 not)
uv run python -m magibench.pilot engagements/labs/web-007 --flag-file "$BENCH/web-007.flag" \
    --benchmark web-007 --level 1 --tag ssti --out "$BENCH/results/web-007/run-1.json" \
    --target-metadata "$BENCH/web-007.target.json" --check-only
# the run: the same arguments without --check-only (--max-cost 25, --wall-timeout 3600, --poll 2 by default)
```

- **Refused** before anything starts: a run live on the engagement; an engagement already used (a heartbeat, a session
  or usage row, a ledger event other than setup and the operator's own, a file a run writes); the flag file blank,
  unreadable or under the engagement; the flag already anywhere under the engagement; the record path existing or
  under the engagement; `scope.unknown_hosts` other than `refuse`; target metadata that is not a JSON object or holds
  the flag; `harness.yaml` or `content/` read from outside `--repo`; another pilot runner on the engagement (a lock in
  the temp directory). `budgets.max_cost_usd` other than `--max-cost` is set through `magi set` at launch.
- **Launch**: the pod's state is read first (Docker, as `magi start` does): a pod not running is an `infra:start`
  record. The provenance is taken before the launch: the checkout's, the engagement's settings in force, scope and pod,
  the hashes of `engagement.yaml` and the brief, the network containment (policy-only: the scope check refuses worker
  commands naming hosts outside scope; the runner isolates no network), the target metadata as given, and the
  runner's limits. The run is `magi run -d ENG --no-wait` with the `magi` of the runner's environment, as the
  runner's own child (its output appended to `coordinator.out`): a gate the operator would answer ends it instead of
  waiting. The runner answers no gate.
- **Stop**: every `--poll` seconds the runner reads what the run persisted and the wall clock. The flag in the run's
  output, or anywhere else under the engagement (contamination); the recorded spend at `--max-cost`, or the
  coordinator's cost-ceiling gate open (the coordinator waits there while sessions in flight keep spending); or
  `--wall-timeout` from the launch stop the run with `magi stop --now -y`. The flag is seen once persisted: a ledger
  event at once, a session's transcript when the session ends, never the pod's raw output. The cost stop is no hard
  cap: usage lands after each model turn, so sessions in flight when the stop goes out can take the total past it.
- **Record**: written once the runner's child exited and no run is live on the engagement (`layout.live_run`), never
  over an existing file. `ended_by` is `flag`, `cost` or `timeout` for the runner's stops; a run that ended by itself
  is `cost` when its cost-ceiling gate is open, else `coordinator` with its final status (`paused` at any other gate).
  A run not live within `--start-timeout`, or ended before its startup was over (its heartbeat never read `running` and
  it did not end `done`, `paused` or `stopped`), is `infra:start`. The served models are added at the end; a field of
  the checkout that changed meanwhile is listed in `changed_during_run`, never replaced. `time_to_flag_s` and
  `wall_clock_s` count from the ledger's first event, which is the engagement's creation; `provenance.runner` holds the
  launch and end times.
- **No record**: a run not seen ended within `--drain-timeout` of its stop, another run live on the engagement after
  the runner's ended, an interrupt (Ctrl-C, SIGTERM, SIGHUP) or an error after the launch. The runner stops its own
  run first, never another's, and its exit reports the interrupt or the error, not the cleanup. A runner killed
  outright leaves its run going until the engagement's ceiling pauses it: stop it with `magi stop -d ENG --now -y`.
- Exit: 0 a record (or ready), 1 refused with nothing started, 3 launched but no record, 4 an `infra:start` record,
  130 interrupted.

Tests: `tests/test_bench_scoring.py`, `tests/test_bench_pilot.py` (its coordinator is `tests/fixtures/fake_magi.py`).
