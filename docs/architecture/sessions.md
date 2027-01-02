# Sessions

A session is one conversation between a model and the harness, held by the `pi` agent in a runner container. This file follows a session from its start to what its ending means for the work. It says when a session is resumed and when a fresh one takes over, what limits it, how work moves to another model, how the planner's session differs, and how a steer reaches a session that is already running.

A *binding* names the model, its provider and the runner a session uses. A role's *chain* is its list of bindings, tried in order.

## A session's life

The coordinator records a handler's start in the ledger first (`handler.spawn`), and that record makes the row active. A start that opens a fresh session or begins a stage counts against the run's spawn allowance. The runtime then checks that the engagement is valid and that the pod and the binding's runner are up, serves the session's tools, builds its prompt ([`stages.md`](stages.md#stages-and-sessions)) and opens `pi`, which is allowed no tool but the harness's. A row in the sessions table, marked `working`, appears once `pi` has opened.

![A model session: which model runs it, a stage, and what happens when it cannot simply go on](../images/session.svg)

The session then takes one turn after another. In a turn the model may make many calls, each of which sends the whole conversation again; the harness records the tokens, the cost and the model that answered. If a model other than the binding's answers in a turn that runs to its end, the session ends as a refusal, because its conversation can no longer be trusted to be that model's.

As the session opens, the runtime leaves a small file in the engagement's `transcripts/` that says what it was started with. At the end it closes `pi`, copies the transcript beside that file, and writes what the session came to in its row of the sessions table: how it ended, the hand-back, the usage, the limit that cut it if one did. It does not write to the ledger. A later pass reads that row and records the `handler.return`, together with everything the ending costs the row.

Because the start and the result are each on record, a coordinator that dies loses neither. The next one settles a session that had ended as it ended, gives back the start of one that was cut, and opens a start that never became a session.

The id of a `pi` session is a random UUID, kept across resumes. A provider can receive it as a cache or routing key, so it names no engagement, target or worker.

The planner's turns and the brief intake are single prompts rather than sessions with a loop, and have no row in the sessions table.

*In the code:* `runtime/worker_run.py` (`Runtime.run_worker`), `runtime/turnloop.py` (`TurnLoop`), `runtime/request.py` (`SessionRequest`), `runtime/pi.py`, `runtime/ending.py` (`write_back`), `coordinator/stages.py` (`start`, `settle`), `state/runs.py`.

## Turn limits

While a session works, its turn may last as long as something happens. It ends after the role's `turn_timeout_seconds` of silence (1800), and a guard that looks every second also ends it when the session has used up its tool calls, had several refused results in a row, only polled or slept for too long, or called no harness tool for too long. [Limiters](#limiters) lists them all. In most of these cases the session gets one last turn, the *wrap-up turn*, to hand back from what it already knows.

A turn that ends by itself without a hand-back is answered with a nudge, twice at most. No nudge is sent when the session has asked for a gate that is still open: it then parks and waits for the answer. An empty turn, in which the model produced tokens but neither text nor a tool call, is counted apart, and the second one ends the session. Two turns in a row without a tool call, the last of which declines the work in words, end it as a refusal. A session has 40 turns, and all these counts begin anew when it is resumed.

*In the code:* `runtime/turnloop.py` (`TurnLimits`, `_TurnGuard`, `prompt_turn`), `mcp/budget.py` (`ToolBudget`, `StallWatch`), `config/defaults.py` (`WORKER_MAX_TURNS`).

## The context line

Every model call sends the whole conversation, so a long session is replaced rather than left to grow. Three thresholds decide when. The mark and the line are compared with the *working context*: the tokens the last call sent and got back, less the fixed prompt, which is the system prompt and the tool definitions. The ceiling is compared with all of them.

| Threshold | Where it lies | What happens there |
|---|---|---|
| the mark | half of the line | nothing ends, but the next stage opens a fresh session instead of resuming this one, and skill material met from here on is left to that stage |
| the line | the lowest of 40% of the room, the role's `context_retire_tokens` if set, and what leaves 12,000 tokens under the ceiling | the session gets a wrap-up turn and is *retired*: it is never resumed |
| the ceiling | 90% of the whole window | the session is cut at once, with no wrap-up turn |

The room is the model's window less the fixed prompt.

Reaching the line never interrupts a tool call. The calls already issued run to their end, and the session is stopped before the next model call. A session that ends by itself is retired if its last call was at or over the line; one the coordinator cancels is closed without that check.

A wrap-up turn is short: `coordinator.wrapup_timeout_seconds` (300) and four model calls. Text that is too long for a hand-back is cut there instead of refused. If the session still does not hand back, its last words are kept for the next session.

The eviction makes a running session send less. It is on for the planner, whose one conversation goes on from turn to turn, and off for any other role until `context_keep_results` and `context_evict_every` are both set; 0 for either turns it off. Older tool results that can be read again, from a job's output file or by the same call, are then sent as a single line that says where to read them. The point behind which results are shortened moves only every few calls, so that the provider's prompt cache stays useful in between. The harness's own words to the session, such as a steer or a refusal, are never shortened, but skill material that came with a steer is, where the session has the tool that opens it again. The same call returns what stands when it is made: a view of the ledger as it is by then, and of the coordinator's log only what its rotation left.

*In the code:* `runtime/context_budget.py` (`Line`, `context_policy`), `docker/runner-pi/stop.ts`, `runtime/ending.py` (`write_back`), `mcp/registry.py` (`Tool.reread`), `mcp/results.py` (`HELD`).

## Resume

A hand-back ends a stage but not the session, which is stored. When the row starts again, one rule decides between resuming the stored session and opening a fresh one. The conditions are asked in this order, and the start's record keeps the answer in `why`:

| Condition | Answer | `why` |
|---|---|---|
| the row has no stored session | fresh | `first`, or `retired` or `ending` when an ending took it away |
| the session was retired | fresh | `retired` |
| the start runs on another binding than the session's | fresh | `binding` |
| the start begins a stage, and the session is past the mark or its size is unknown | fresh | `mark` |
| the start goes on with the stage in course or answers a review's revise, and the session is at the line | fresh | `line` |
| none of these | resumed | `course` when it goes on with the stage in course, `begins` when it begins a stage or answers a review's revise |

A start that goes on with what is in course, after a gate's answer for instance, stays on the session's own binding as long as that session was not retired and the binding is usable for the row, even when the session is at its line and a fresh one must be opened. Otherwise it picks a binding as any start does. A start that begins a stage picks its binding first, and the rule then compares the two.

A stored session is dropped, so that the next start is fresh, after a refusal, empty turns, a rate limit or a billing refusal, after a retired session that failed or gave no hand-back, after a stage aside when the row's own stage is still in course, and after a hand-back that left its stage *spent* ([`stages.md`](stages.md#a-spent-stage)).

A fresh session reads a first message with its assignment and the row's brief. A resumed one reads a shorter continuation, with the standing orders of its row as they stand. When it begins a stage, that is the new stage, what others recorded about its row since its last turn, and the skill files it has not opened. When it goes on with a stage, it is the reason it goes on and what waits for it, such as a decision or a steer.

*In the code:* `coordinator/launch.py` (`resume`, `wake_binding`), `coordinator/memory.py` (`TargetMemory`), `runtime/prompt.py` (`build_first_message`, `build_continuation`).

## Endings

Every session ends in one of the ways below. Each ending also has a *cause*: the work, the provider, the runner, the harness or the operator. Only an ending the work caused counts against the row.

| Ending | What it means | What happens to the work |
|---|---|---|
| hand-back | the worker finished its stage | the next stage is derived from it; the session is kept unless it was retired. One that reports a refusal of the model counts as a refusal |
| parked | the session waits for a gate | it is resumed with the decision |
| retired | a limit, or the word of the operator or the planner, ended the session before it handed back | the stage goes on in a fresh session |
| error, no hand-back, cancelled, reply cut at its length limit | the session broke off | the stage goes on. When the work caused it, the row counts an error, and the second in a row holds it for the operator by a `fault` ask |
| refusal | the provider's safety filter or the model declined | the row passes over the whole model family until the operator vouches for the work |
| empty turns | the model answered nothing, twice | the binding is passed over for this stage |
| rate limited, billing | the provider refused the call | the provider is left alone for a while ([Provider cool-downs](#provider-cool-downs)) |
| unavailable, resume failed, not started | the infrastructure failed, or the run was stopping | nothing is charged, and the stage goes on at a later pass |

An error the provider or the runner caused does not count against the row. The same binding is tried again, and once it has failed twice in a row it is passed over for the stage. When no binding is left, the row is held and the operator is asked. The harness's own failures are counted apart and end the same way.

The text the harness keeps of a session that did not hand back passes the secret gate where the target owner gates secrets.

*In the code:* `runtime/ending.py` (`Ending`, `cause_of`, `kept_text`), `coordinator/stages.py` (`_charges`, `_uncharged`, `_errored`, `_pass_on`), `coordinator/chain.py` (`passed_over`).

## Limiters

When the harness ends a session, the *limiter* names the limit that did. If a second limit cuts the wrap-up turn, the first is kept. The defaults stand in brackets.

| Limiter | What was reached | Cause |
|---|---|---|
| `retire_line` | the context line | harness |
| `context_ceiling` | the context ceiling | harness |
| `turn_cap` | the number of turns | harness |
| `turn_timeout` | silence for `turn_timeout_seconds` (1800), or a wrap-up turn past its time | harness |
| `wall_time` | the total time of a reviewer's or reporter's session | harness |
| `tool_error_streak` | 6 broken tool results in a row | harness |
| `tool_budget` | the number of tool calls | work |
| `refusal_streak` | 6 refused results in a row | work |
| `magi_idle` | no call to a harness tool for `magi_idle_cancel_seconds` (300) | work |
| `poll_timeout` | only polling or sleeping for 600 seconds | work |
| `stall` | the last 25 calls recorded nothing new, and half or more only polled or repeated | work |
| `drain` | the time a run gives its sessions as it ends | harness, or operator when he stopped or finished the run |
| `roe_grace` | the grace after the rules of engagement closed the window | operator |
| `operator` | the operator's stop, cancel, hold, set-aside or close | operator |
| `restart` | the coordinator died while the session ran | harness |

The work is charged only for limits the model reached by its own conduct. A limit that comes from the harness's sizes and clocks is not the row's fault.

*In the code:* `runtime/ending.py` (`Limiter`, `LIMIT_CAUSE`), `runtime/control.py` (`WorkerControl.cut`), `coordinator/reconcile.py`.

## Pod work

Jobs and terminal sessions that a handler starts in the pod outlive its session. The row's next handler session takes over those that still run, before its first prompt, and is told what it now owns.

They are ended when the row gives them up: when it is closed with a verdict, when the operator cancels it, or when the rules-of-engagement window cut its session. A row that is only held or set aside keeps them, with the listeners it booked by purpose. A stop of the run and close-out end the pod work of every row, and the start of a run ends what no row keeps any more.

A crack is ended earlier than that when it alone keeps the run going: every session in flight has done nothing but wait for one for five minutes, no other job of theirs still runs, no row may start and no decision is awaited. The coordinator looks every 20 seconds, and then stops every crack that still runs. It records the end first, so the session's wait says who stopped the job. A crack that runs while a run waits for the operator goes on.

The report lists each crack that did not finish, with its word list and how far it came where the tool printed that. The coordinator reads this from the output of the job as the run ends, so a crack whose output was redirected or silenced counts as unfinished. It knows a crack by the command its job was started with, or by a script in the workspace that this command runs, looked for in the directory the job started in. One typed into a terminal session has no job and is not listed.

Ending a job may fail. The coordinator tries again at each pass, ten times, and then every half hour. A process that detached from its job is not seen as the row's and goes on.

A listener port goes back to the pool once a look at the pod shows that nothing listens on it, while no session of its row or of the row's helpers is at work. That holds of every port of a closed or cancelled row, and of one booked by its number, such as SMB 445, which exists once in a pod, also while its row is open, held or set aside. A relay or a shell left listening keeps a port. A pod that cannot be asked frees nothing. A resumed session of the row is told which ports it still holds. When a port has gone back while its old target still answers a coercion, that answer can reach the row that books the port next.

A job that holds a network interface by which the pod routes a network carries the work of every row whose host lies there: a tunnel's proxy does, and so does a layer-3 SSH tunnel. The coordinator records such a job as a *support*, with its networks, the ports it listens on, the hosts that are connected to it from outside and the row whose session started it. Each network is `up` or `down`. It is down when its route has no link, when nobody holds its interface, and with the whole support, which is down once its job has ended or has lost the last peer it had. What is down keeps what was last seen of it, since the interface and its routes can vanish from the pod with the agent. When another job routes the network afterwards, it takes the place of the ended one.

Who uses a support is never asked of a session. It is used by each open row whose host lies in one of its networks, and by each pipeline run started there, even when the row of that run was cancelled. A row known by a name counts when every address the map has for that name lies behind a support; one whose address nobody recorded is not counted, and neither is the host the tunnel itself stands on.

A support outlives the row that made it. While that row is open its sessions own the job and may restart it. When the row gives its pod work up and another row still works through the job, the harness takes the job over before it ends the rest, so no session can end it any more, and its port stays booked. It ends once nothing works through it. The operator ends it sooner by its id, with `cancel su-1`. When the rules-of-engagement window closes, the job of every support ends after the last session has; the support stays on record, `down`. The tunnel of a scout or a helper is a support too once its session has handed back; where that session ended otherwise, the tunnel may end with it. One that runs in a terminal is no support: it ends with its session or its row.

When a path is lost that open rows need, one row repairs it: the one that answers for the support, as a rule the one whose session made it, closed or not. It gets a `repair`, a stage aside, and the repair's session takes the support's job over, from the harness or from the sessions that held it before, so it alone may end that job and start it anew. A session of the row that is already at work is told in a steer to repair the path first. What a session came to is read from a look at the pod that began after its return. Until then the row starts nothing, so a second repair never runs beside the first. A repair that parks on a gate of its own goes on once the gate is decided.

The repair passes to another row when this one is held, set aside or parked on a gate by a stage of its own, or when it is finished and the operator cancelled its last session. The oldest waiting row that can take it then answers for the support. When two repairs have ended and left a network down, the support lets go of it. The journal says so, the map has the hosts there as `unrouted`, and each row that waited is told to build a way of its own, which brings a support of its own. A repair that was cut, or that its model's provider ended, is not counted, and a path that came back and is lost again has two repairs more.

The coordinator looks at the pod beside the pass, with one command that reads its jobs, interfaces, routes and sockets, and ends in the same step what the look shows that nothing keeps. It does so after a job started or ended, a port was booked, a session returned, a row closed, or a scan of its own started or ended, and every 30 seconds while a support is used or a row waits for a port. A look that fails holds no ending back: what a used support was last seen to run on is spared, and the rest ends.

*In the code:* `state/supports.py` (`seen`, `carrying`, `behind`, `users`, `shared`, `unkept`), `state/fold/supports.py`, `coordinator/reconcile.py` (`given_up`), `coordinator/cracks.py` (`follow`), `coordinator/loop.py` (`Coordinator.reap_left`, `reap_start`, `_reap`), `coordinator/stages.py` (`look_due`, `looked`, `parted`), `coordinator/repairs.py` (`hand_on`, `due`, `takes`, `let_go`), `exec/service.py` (`take_over`, `look`, `reap_jobs`), `state/listeners.py`, `state/runs.py` (`Runs.cracks`).

## The chain walk

A role's chain is its `binding` followed by its `fallback` list. A handler, a scout or a helper can also name another chain for a class of stage, under `by_class`: a revise stage is of class `review`, a CVE stage of class `cve`, a stage whose skill is a recon one or the OSINT one of class `recon`, any other `exploit`. The planner, the reviewers and the reporter have one chain for all they do. On a repository and its surfaces every stage is of class `audit` once the role has a chain for it. An engagement that sets a role's `binding` or `fallback` for itself drops that role's `by_class`: its own chain then serves every class.

A pick takes the first binding of the chain that can be used. It leaves out those this work has passed over, those a conformance check has taken out ([Binding health](#binding-health)), those that lack something the role needs (a screen helper needs images), and, for a review, the authors' families. Bindings whose provider is cooling down or full ([Full providers](#full-providers)) are left out too, unless no other remains. Then the first full one is taken, and a cooling one only when none is full.

What makes the work move on differs by role:

- **A handler** gets one session per start, and its next start reads from the ledger what to pass over. A refusal rules out the model family for the row, empty turns rule out the binding for the stage, and a provider's or runner's error does so only after its retries.
- **A helper** moves on when its binding stopped it: a refusal, empty turns or billing. **A scout** moves on also after an error that was not its own doing.
- **A reviewer** and **the reporter** move on when the session did not finish the job, and a turn of **the planner** when it gave no answer. A review of drafts does not move on for the rest once some verdicts stand: the drafts left over stay owed. Each of the three has two sessions at most for one walk of its chain. A review that the operator then opens to the author's family walks again.

A move is written to the ledger as a `hop`, of kind `fallback`, `stuck-escalation`, `retired` (a session was retired, and a fresh one goes on) or `rate-limited` (a handler's session ended so).

*In the code:* `coordinator/chain.py` (`ChainWalk`, `ended`, `passed_over`), `coordinator/policy.py` (`pick_binding`, `row_stage_class`, `refused_bindings`), `coordinator/capacity.py` (`Capacity`).

## Stuck escalation

A handler role can name a second list, `stuck_escalation`, usually of stronger models. A row looks stuck after a hand-back, or a retirement the work caused, when one of three things holds: two hand-backs or retirements in a row brought no new evidence, one of its open facets is one attempt short of its cap, or the row has used 60% of its attempts without a finding.

The next start of a stuck row that picks a binding takes the first usable one of that list. A row escalates at most twice over its whole life. If no binding of the list is usable just then, the row runs on its ordinary chain and the escalation stays owed. Stages that say nothing about the row's coverage, such as a revise stage, never mark it stuck, and neither does a session that ran on a binding of that list.

*In the code:* `coordinator/policy.py` (`stuck_reason`, `escalation`), `coordinator/stages.py` (`_weigh_stuck`), `coordinator/memory.py` (`TargetMemory.progressed`).

## Provider cool-downs

When a provider or a runner fails, its bindings are left out of the picks for a while:

| Cause | What cools | For how long |
|---|---|---|
| billing: the account's spend, credit or login was refused | every binding of the provider | six hours |
| rate limit | every binding of the provider, or only those of the model where the provider limits each model apart | the wait the provider names, seven days at most; an hour for a spent allowance of one model that names none; else ten minutes |
| outage: the provider is down or overloaded | every binding of the provider | two minutes |
| the runner is unavailable | every binding on the runner | one minute |

A cool-down starts when a session ends for that cause. An error text the harness does not recognise starts none. A second failure can lengthen a cool-down and never shortens it. Those of providers and models are saved with the runner, so `magi web` and a later run honour them. The System page and `magi runtime cooldowns` list them, and the operator can end one from either, during a run too.

*In the code:* `runtime/ending.py` (`provider_cause`), `coordinator/capacity.py` (`Capacity.provider_failed`), `runtime/health.py`, `runtime/provider_errors.py`, `commands/host.py` (`_end_cooldown`).

## Full providers

The operator can say how many sessions of a run a provider takes at once, with `runtime.providers.<provider>.max_sessions`. Without it there is no limit. The sessions of all bindings that spend one allowance count together: those of one model where the provider limits each model apart, else those of the whole provider. Sessions of every role count, a turn of the planner and a heal probe among them, each from its start to its end. A session counts before the next one is picked, so the rows that start in one pass spread over the chain.

A full binding is passed over by the picks, those of a stuck escalation included, and is free again once one of its sessions ends. It has not failed, so nothing is saved with the runner and no cool-down is listed. The limit delays no work, because a chain with no free binding still gives one.

A conversation does not move for it. A handler's start that goes on with what is in course and the planner's next turn stay on the binding of their session, full or not, so a provider can run more sessions than its number. A handler's start that begins a stage picks as any other does. Each run counts its own sessions, and does not see those of another run or another program on the same account.

*In the code:* `coordinator/capacity.py` (`Capacity.full`, `Capacity.pick`), `runtime/health.py` (`limited_model`, `declared`).

## Binding health

`magi runtime conform` checks that each binding behaves as the harness needs, and its results stay with the runner. They decide whether a binding is picked:

| State | Meaning | Picked |
|---|---|---|
| ok | the last check passed | yes |
| stale | it passed, before the runner's last update | yes, with a notice |
| not run | the runner has no result for it | yes, with a notice |
| failed once | the last check failed | only as a role's first binding |
| failed | two checks in a row failed, or the operator acknowledged a failure | no |
| unreadable | the runner's record cannot be read | no, for every binding of that runner |

The coordinator checks a failed binding again by itself when a pick would have wanted it: after half an hour, twice as long after each further failure, six hours at most. This smaller check covers three things: that a session opens, that a turn ends, and that `pi`'s own tools are refused. One pass makes the binding usable again.

*In the code:* `runtime/health.py` (`Health`, `skipped`, `HEAL_FACETS`), `runtime/conform.py`, `coordinator/capacity.py` (the heal probe).

## The planner's session

The planner has one conversation per engagement, taken up again for each turn. Only one turn runs at a time, whether the coordinator or a `magi turns` process runs it. The newest `planner.turn` record says how far into the ledger the planner has read and which session to resume, so a restart needs nothing else.

A turn starts for one of two reasons. The operator wrote in the planner's thread, or the ledger gained a record that calls for a decision, such as a hand-back, a hold, a handler's question or a scout's result. The planner's own records start none, nor does the hand-back of a stage aside. A gate left to the operator, an achieved attempt or an accepted finding starts none while what the plan rests on is as the last turn read it. A new foothold starts one whatever the plan rests on: a login or a chain link that gave the run a place or a level no record gave it before, or a further account of a directory's domain at one it holds ([`ledger.md`](ledger.md#footholds)). No other login or link starts one, be it a repeat, a second user of an application or a host, or a return after a loss. While the rules of engagement or the spend hold the run, only messages start a turn.

A message the operator writes while a turn runs joins that turn. It is put before the result of the session's next call, in the operator's block and under its id, taken from the thread as the result goes back, so that a message sent while a tool works is read by the very next model call. The turn's record in the thread names it from then on, with the place where the turn's earlier words and look-ups end, and what the planner writes after it is the answer. If the result does not go back, the message waits again. When the session fails, the one on the next binding finds every message the turn holds in its prompt. A message sent during a turn's last model call finds no result to go with, and opens the next turn. The turn keeps the cause it started with, in the ledger and in the spend.

What can wait opens its turn only once ten seconds have passed since the last one ended, so that one turn reads what comes close together. A gate left to the operator can wait, a new access or foothold can, and so can a hand-back, unless its row begins nothing before the planner has read it ([`stages.md`](stages.md#the-planners-reading)). As soon as anything else is unread, a question or a stalled row for example, the turn starts and reads all of it. So it does when no session is in flight. The time is counted from the last turn's record, which a restart does not change.

The turn's prompt opens with where the run stands: the slots in use with each handler's row and the age of its stage, the rows counted by state, the gates that wait for the operator, and the five rows that would start next. It then gives the planner the records it has not read, a hand-back's with the first 400 characters of its summary, and what changed on the rows they name. For each foothold that one of them gave it tells who holds it, the last four accesses of the way there, the checklist steps open on its host, without its leads, and the credentials that got in elsewhere and nobody tried there. Below stand the open goals, read backwards: which hosts of each are held, lost, only reached, or have no way in. The records a digest leaves out, such as a start or a failed attempt, are counted by kind. The saved stages that wait on the same hosts stand beside them, each with its age and what its host gained since ([`stages.md`](stages.md#the-planners-reading)). When one of the records is a new access, a new foothold or a new credential, it also lists the dead ends that wait for a condition, so that the planner can record that one is met. A fresh session is first given the brief, up to 4,000 characters and with the call that reads the rest, a snapshot of the run, the open facets, the standing orders, and the picture its predecessor wrote with the `picture` tool. The snapshot lists the gates and the handlers, so where the run stands leaves them out there.

Each part has a bound of its own, whatever the number of rows, and says at its end how much it left out and which call reads it. A resumed session is given at most about 36,000 characters: 12,000 of records, 6,000 of footholds, 2,000 of open goals, 8,000 of rows, 4,000 of dead ends, 2,000 of its settled requests and 1,900 of where the run stands. A fresh one is given up to 31,000 more, of which 12,000 are the snapshot and 6,000 the open facets, and the standing orders, which are never cut. A turn that answers the operator has his messages whole besides, what they mention, and what the thread holds since the last turn, or for a fresh session a summary of it, up to 16,000 characters.

With a picture the planner can write a **status** for the operator: where the run stands and what comes next, a line each, and where there is something to say, a sentence on why and one on what holds it up. It is written in plain words, as `content/roles/planner.md` asks, and redacted as the picture is. It stands until a later picture brings another, or until the operator resets the picture. The Planner page shows it over the conversation, and `magi status` opens with it. The run view and the debrief do not, since what they say is read from the ledger and no model words it.

A turn has two bindings at most, 600 seconds for all of it, and one budget of tool calls, which `queue` and `stage` do not draw on. The first message that a turn reads on its way raises that budget until 12 calls are left, where fewer were. A turn opens a fresh session when the last one ended at its context line or was lost, when it runs on another binding than the last, and when the operator has reset the picture. A session that fails makes the turn try the next binding. A turn no binding answers is recorded without an answer, and the next reason starts another. If the turn breaks on an error of the harness, or the ledger refuses its record, the planner takes no further turn in this run, which goes on without it.

`coordinator.planner_session` says how much of this is on:

| Value | Effect |
|---|---|
| `off` | no turn runs; the value when unset and the planner role has no binding |
| `shadow` | the planner reads and answers, and its directives are journaled but change nothing |
| `direct` | the directives listed in `coordinator.planner_directs` take effect; the value when unset otherwise |

By default that list leaves out `open_surface`, `retire` and `promote`. A turn that runs outside a run has no directives at all. In `supervised` mode what changes the plan of a row or ends a session's turn becomes a card the operator approves or refuses: `order`, `stage` unless it keeps the stage, `open_surface`, `interrupt`, `wrap_up`, `retire` and `promote`.

*In the code:* `coordinator/turns.py` (`turn`, `pending`), `coordinator/loop.py` (`wake_planner`), `coordinator/planner.py` (`LlmPlanner`, `Outside`), `coordinator/directives.py`, `coordinator/frame.py`, `state/wakes.py` (`WAKES`, `WAITS`, `PAUSE_S`, `digest`), `state/views/status.py` (`run_now`), `state/views/planner.py` (`reading`), `state/text.py` (`fitted`), `state/standing.py` (`picture`, `status`), `config/schema.py` (`planner_session`), `config/defaults.py` (`planner_directs`).

## Steers

A steer is a short instruction to the session that works a row. The operator, the planner, the coordinator or the harness writes it to the ledger, for one row and the rows made under it; the operator's may also address every row (`*`).

Each session keeps its place in the ledger and reads a steer when it passes it. A running session gets it with the result of the next tool it calls; a session that starts or resumes finds it in its first message. An urgent one, such as an interruption, ends the running turn and becomes the next prompt. A steer counts as read once the text that carried it has reached the model, so it may be delivered twice, but it is not lost.

A steer belongs to the stage during which it was written. If that stage ends before anyone read it, the planner's and the harness's lapse, while the operator's and the coordinator's are carried to the next stage. The operator's word ranks first: the text names his steer as authoritative, and the planner's is shown apart from it.

An unread steer that is not the planner's keeps an open row from closing. No steer releases a held row or reopens a closed one.

What other rows record can reach a session the same way ([`tracks.md`](tracks.md#shared-intel)), and so can a review ([`reviews.md`](reviews.md#revise-stage)).

*In the code:* `state/steers.py` (`LAPSING`, `cursor`), `coordinator/inbox.py` (`SessionInbox`), `state/inbox.py`, `coordinator/live_commands.py`, `state/fold/control.py` (what a planner's steer may address), `mcp/results.py`.

*Read next:* [`stages.md`](stages.md), [`worker-tools.md`](worker-tools.md), [`gates.md`](gates.md).
