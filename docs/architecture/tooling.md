# Host-side tooling

The scripts under `scripts/` are for whoever works on MAGI: they check it, measure it, or confine a command while it runs. They are no part of the package and run on the host. `provision-tools.sh`, which installs tools for the pods, belongs to [`pods.md`](pods.md#provisioning). Continuous integration runs `scripts/check.sh` on every push to main and on every pull request. The operator starts everything else by hand. The bench, the planner check and the mutation runner are never started from a check, a hook or a schedule, because they cost money or take hours.

The last section tells how a change of MAGI itself is measured, by comparing groups of runs.

## Repository checks

`scripts/check.sh` runs all its steps, also after one failed, and names the failed ones at the end.

| Step | What it checks |
|---|---|
| ruff | the style of the code, the tests and these tools |
| the unit suite | in the sandbox, on every core |
| prompt sizes | nothing: it prints how much of the rules and of its role file each role reads |
| basedpyright | the types |
| the scale gate | in the sandbox, that the hot paths do no more work on a larger ledger than their budget allows |
| pins | in the sandbox, that the runner's versions agree between `harness.yaml`, or `harness.default.yaml` where there is none, and its Dockerfile, and that the images the stack is built from are pinned by digest; the pod's image is not looked at |
| the web client | its lint, its types and its build |

`--fast` leaves out the types and the scale gate. What follows `--` is passed to pytest, so that one file or one test runs in place of the suite. `scripts/install-hooks.sh` installs a hook that runs `check.sh --fast` before each commit.

The scale gate counts the work of the hot paths on two synthetic ledgers, the second four times as large as the first: SQL statements, rows decoded, events read, hosts and gates visited. It times nothing, so its result is the same on every machine. Most paths may do at most 4.5 times the work on the larger ledger. A path whose cost must not depend on the size, such as applying one event, a steady tick or the scope check of one command, may do 1.2 times, and no more than the counts recorded for it. The linear costs that remain are listed [beside the test](../../tests/scale/README.md). `scripts/scale_bench.py` times the same paths, for a comparison before and after a change on one machine.

*In the code:* `scripts/check.sh`, `scripts/prompt_sizes.py`, `scripts/install-hooks.sh`, `scripts/scale_bench.py`, `tests/scale/`, `.github/workflows/check.yml`.

## Test sandbox and memory cap

`scripts/sandbox.sh` runs a command where it can damage nothing. The whole filesystem is read-only, the checkout included. `/tmp` is empty and private, there is no network, and the checkout's `engagements/` and the sockets of Docker and the host agent are not there. Every process the command starts ends with it. Where the sandbox cannot be built the script fails and runs nothing.

A command that must leave output names a directory with `--rw`. It has to exist, be the caller's own and lie under `/tmp` or `/var/tmp`. It may neither lie in the checkout or the home directory nor hold one of them. Links are followed first.

The unit suite runs there and nowhere else, because several of its stand-ins for a pod run the command under test in the host's own shell. A destructive line that a check lets through would hit the operator's files. The suite refuses to start where it could write the home directory or the checkout, and so do those stand-ins in any other script. The scale gate and the check of the pins run there too. Only the integration tests, which need the real Docker and are selected with `MAGI_INTEGRATION`, stay on the host.

`scripts/capped.sh` runs a command under a memory ceiling, 10 GB unless `CAP` says otherwise. The kernel kills what goes past it, and the rest of the session is left alone.

*In the code:* `scripts/sandbox.sh`, `scripts/capped.sh`, `tests/conftest.py` (`pytest_configure`), `tests/fixtures/sandbox.py`, `tests/fixtures/pod.py`.

## Tools run by hand

Each of these has a README beside it that tells its options, its output and what it does not show.

| Tool | What it is for |
|---|---|
| [Scope replay](../../scripts/replay/README.md), `scripts/replay/` | shows what a change of the scope check does to calls that workers really made, and whether made-up calls get the verdict they must |
| [Bench](../../scripts/bench/README.md), `scripts/bench/` | runs one challenge whose flag is known, and scores a run against it |
| [Mutation runner](../../scripts/mutation/README.md), `scripts/mutation/` | shows which small changes to the code the unit suite would not notice, and which tests add nothing to what others catch |
| [Planner check](../../scripts/plannercheck/README.md), `scripts/plannercheck/` | runs turns of the planner's session on a known ledger and judges the directives it gives |
| [Skill measurement](../../scripts/skillmeasure/README.md), `scripts/skillmeasure/` | tells from a run's files whether a session opened the skill material a steer brought it |

A change to `exec/` or `mcp/` must show `changed 0` in the scope replay, and when it does not, the changed verdicts go to the operator. The replay runs recorded tool calls through the real worker tools, once with the old code and once with the new, over a pod that is faked: nothing runs a command or reaches a network. Its archived calls are engagement data and stay outside the repository, and so does the directory a replay works in. Two companions serve whoever joins a scope change. `verify.sh` compares the verdicts on the texts of the scope tests between two trees, runs the test files it is given, and runs the replay against main. `classify.py` shows the calls that one side alone refuses, and those both refuse with another text. All but the usual command words is masked, so that they can be read without showing engagement text. A call that changed between passing and an error stands only in the replay's own report.

## Comparing groups of runs

Two runs of the same setup do not come out alike, so one run before a change and one after it tell nothing. `magi eval report` reads several ledgers and says whether two groups of runs lie apart: three runs or more of one machine before the change, as many after it, and nothing else changed in between.

```bash
cd engagements/labs
magi eval report old-1 old-2 old-3 --against new-1 new-2 new-3 --measure "cost:root flag"
```

`--measure` is the one figure the verdict is on, chosen before any is seen: `cost:` or `time:` with words of a goal's sentence, or for the whole run `spend`, `time`, `sessions`, `gates` (those the operator decided) or `refused` (tool calls). Every measure is better when lower. The figures to judge a flag hunt by are the cost up to the user flag and the cost up to the root flag. For the report to know both, the brief of every run states each as a goal of its own; with one goal for the two, only the first flag read has a cost:

```markdown
## Goals
- The user flag is read.
- The root flag is read.
```

The rule is the simplest that is exact for a few runs. A group is `BETTER` or `WORSE` only when each of its runs lies beyond every run of the other, with three runs a side at least. Chance alone does that one time in ten with three runs a side and one time in 35 with four, and the report prints it beside the word. Anything else is `inside the noise`: these runs do not show a difference, which is not to say there is none. No average, interval or model of the spread is computed. A goal that was not reached counts as dearer than any price where the run had nothing left to try, and as dearer than what the run had spent where a ceiling or `--max-spawns` ended it.

A run counts when it came to an end of its own: its goals met, a standstill, or a ceiling. One that broke, that has not ended, that the operator stopped or steered, or whose own starts were run by different code, content, chains, bindings or keys of `harness.yaml` is left out by name. So is one where the measure goes up to a goal that was declared met with no step that names it. An answer to something the run asked is no steering.

Below the verdict stand the runs left out, each with why, and then what differs between the groups: what ran them ([`run.md`](run.md#what-runs-a-run)), the models that served them, the settings, the goals and the targets. If more than the change is listed there, the verdict is on all of it. The other measures follow with no verdict, since among ten of them one lies apart by luck, then what ran each run and the milestones of each, with the cost and the time up to them.

Without `--against` the command prints the same of one group. Three runs with nothing changed come first: they show how much MAGI differs from itself. Archived engagements are read as well, and no ledger is changed. What was learned on one machine is judged on another, and since the models may know a retired machine's write-ups, a result on one says nothing about targets nobody has written about.

*In the code:* `state/compare.py` (`Sample`, `reading`, `chance`, `render`), `cli/host_cmd.py` (`eval_report`).

*Read next:* [`scope.md`](scope.md).
