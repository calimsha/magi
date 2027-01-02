# A run

A run is what happens between `magi run` and the moment the coordinator exits. One coordinator process owns one engagement for that whole time. It holds the engagement's lock, decides which target gets a worker next, and records what the workers do in the ledger. No model takes these decisions: a handler can ask for a helper and the planner can direct the rows, but each request passes the coordinator's rules, and a gate is decided only by the operator or by the written gate policy.

![A run in three parts: before the work on the targets, pass after pass, the end; then the other ways it can end](../images/run.svg)

This file follows a run from its start to its documents. Two terms recur. A *pass* is one round of the coordinator's loop. To *hold* something is to keep it from starting until an answer or a condition frees it.

## From start to the first worker

Some faults are found before the lock is taken: no binding is configured, one of the roles every run needs (handler, reviewer, reporter) has none, the engagement does not validate, or a content file that a prompt or a checklist is read from does not parse. `magi run` then prints the fault and exits 2. A second `magi run` on the same engagement fails at the lock and names its holder. So does one started while the pod is made, stopped or removed, or while the planner answers the operator outside a run: the refusal says which.

The rest of the start happens in this order:

1. The coordinator reads from the ledger where each target stood ([`stages.md`](stages.md#what-a-restart-rebuilds)), and ends the pod work that no row keeps any more ([`sessions.md`](sessions.md#pod-work)).
2. If `brief.md`, the bans of `roe.prohibited` or the harness's scans have changed since they were last read, the planner reads them (below).
3. Each default goal of the kind of work is recorded unless the ledger has a goal of its kind, a result or a coverage goal, even a withdrawn one. A run bound to one row records none. Where the mode wants goals confirmed, the operator is asked to confirm them.
4. The provided credentials are copied into the pod and recorded.
5. The run waits for the rules of engagement if they do not allow work yet.
6. The preflight checks the environment.
7. On a first run the coverage is seeded: one row for each entry of `scope.in` that names a target.

After that the passes begin. An ask raised on the way, about the brief, the goals or a failed check, must be answered before anything goes on; under `--no-wait` the run ends `paused` instead. An operator's stop or finish cuts the start short.

### What runs a run

Before anything of it goes out, each run records what runs it: the code, each part of `content/`, the chain of each role with the bindings it names, the other keys of `harness.yaml`, the engagement's settings in force and the options it was launched with. Each has a name and a digest of its value. The bindings of a chain, a model, a number and a choice are written out as well. Any other value is not, since it could hold a path of the machine or a secret, and neither is a model whose id reads as one of the two. Nothing in the run reads this record; `magi eval report` tells groups of runs apart by it ([`tooling.md`](tooling.md#comparing-groups-of-runs)).

The record says how the run began. A setting, a chain or a file of `content/` changed while the run goes on shows in the record of the next run. A run whose content or code cannot be read for its digest starts without a record and says so in its log.

*In the code:* `coordinator/setup.py` (`started`), `state/models.py` (`RunStart`), `coordinator/loop.py` (`Coordinator._record_start`).

### Reading the brief

The planner reads the brief once, in calls without tools. It is handed 400,000 characters at most, cut where a paragraph ends. A run with `--no-planner` or `--row` does not read it. Its credentials, the scope with its order and the rules of engagement are written to `engagement.yaml`, the secrets themselves to `creds/`, and its goals to the ledger. What else a session has to know becomes a standing order or a list of sentences in `engagement.yaml` ([below](#what-the-sessions-are-told-of-the-brief)). The rest stays in `brief.md`, which the planner's session alone reads whole.

If the planner gives no answer, or its answer cannot be applied, the run goes on with `engagement.yaml` as it stands, without what the brief would add to it, and the next start reads the brief again. An answer that brings nothing of a brief that has sentences, not even one it only recognises, counts as none. Until then every fresh session gets the brief itself in its first message, each provided secret as its reference, and the journal says why. The same holds for a brief the operator changes while a run goes on. Before it goes on, the operator is asked about the bans nobody read (below).

A model did the reading, so the coordinator checks it against the brief before it records anything. A name, an address, a rate or a date must stand in the brief as read. A rule that allows or prohibits a technique is recorded in the brief's own sentence when one sentence matches it closely enough; without such a sentence a prohibition is kept as read, since it can only restrict, and a permission is left out. What the brief states is added to the lists of `engagement.yaml`, such as the scope. A rate, a window or a blackout that the file already holds stands, and a different one in the brief is left out. Only a credential replaces the one the file holds under the same name and type.

If a rule was recorded in other words than read, or something of the scope, the rules, the settings or the goals was left out, the operator is asked. Approving goes on without what was left out. Denying stops the run. Three things are left out with no more than a line in the journal: a credential whose secret does not stand in the brief, a list of finding classes the client does not want, where the kind of work has no report for each finding, and what would only have told the sessions something ([below](#what-the-sessions-are-told-of-the-brief)).

### Settings read from the brief

Eleven more settings are what a client writes about: the kinds of step that are always refused (`roe.refused`), the headers that identify the tester (`roe.scan.headers`), the browser's name, the forbidden paths, the depth, the hosts that are only signed in at, the client's GitHub organizations, the word lists a hash may be cracked with (`roe.crack_lists`), how often one account may be logged in to (`roe.logins`), the accounts nobody logs in to or changes (`roe.reserved_accounts`) and the lowest severity that gets a report. The planner names each value with the sentence it stands in. A header, a name, a host or a path must also stand in the brief as read. A word list must stand in the very sentence, since that sentence approves each crack with it. A reserved account must too, and both numbers of a limit on logins, which is one less than a number the sentence says to stay below. A sentence that gives no number of minutes stays a rule in words. A kind of step is refused only where the sentence forbids it whole: "no destructive action" does, "no password guessing" does not. A sentence that forbids a part joins `roe.prohibited`, where the planner did not list it there itself, and stays a ban in words.

Each value is then tried through the check that `magi set` uses. One the engagement cannot take, such as a forbidden path without a gateway that enforces, is put to the operator at the `intake` ask in the words of that check, and the others stand. So is a depth of `testing` where the run would only look, since the operator alone turns it. A value the file holds is not replaced; a list gains the brief's.

Every setting read from the brief, those above and the rules of engagement alike, is applied once for the sentence it came from. What the operator takes back or changes is therefore not set again when the brief is read anew, until another sentence says it; the journal names a prohibition or permission left out for that reason. The change is recorded with its sentences, and of a list with the items each of them brought, so the ledger says where a setting is from. A testing window whose start and end stand apart has two sentences.

### What the sessions are told of the brief

Some sentences of a brief fit no setting that code reads, and a session still has to know them. The planner names each in the brief's own words, and where the sentence alone does not say what it is about, the heading over it or the line that opens its list or its paragraph. That line is put before the sentence as the brief writes it; any other words the planner names are left out. A quote that runs over several sentences is recorded as those sentences, whole and on one line. What no sentence of the brief gives is dropped with a line in the journal, and no run waits for it: the sentence the planner misquoted is then its own alone, and counts as such.

| What the sentence is | Where it goes | Who reads it |
|---|---|---|
| conduct that only a model can keep to, or a hint on a part of the scope | a standing order with the source `brief` | the planner and the sessions of the rows it names |
| whose system it is and what the test is for | `roe.about`, two sentences at most | every session but the planner's, which has the brief |
| how findings are rated, what is known or accepted already | `roe.rating` | the reviewer and the reporter |
| what the report has to be, when and for whom | `roe.delivery` | the reporter, and the reviewer of a document |

An order of the brief is the operator's: he withdraws it as any other, and it counts among the 30 he may have active. The planner says which entries it is about, and it binds their rows where the sentence or such a line over it names each of them; otherwise it binds the engagement. So does one about an entry that has no row of its own, such as a host of a range or of an inventory, and its text then names what it is about. An order past the ceiling is dropped with a line in the journal, and the others stand.

When the brief changed, the run start first compares its orders with the new text, whether or not the planner reads it then. An order is its sentence and the lines over it that it uses: the one before it in its text, and those that name its rows. It stands while the brief holds the sentence whole with these lines over it, and nothing else of the place counts, so a heading it does not use can be reworded. Any other order is withdrawn, and the journal names it: its sentence is gone, commented out or says something else, or a line it uses changed, for which the reading may give it anew. A sentence that still has its order there gets no second one. One the operator withdrew is not recorded again, however often the brief is read and wherever its sentence stands. The three lists are settings like those above: they gain what a changed brief adds, and the operator takes out what no longer holds.

The planner also names the sentences that say nothing beyond a target, a login, a goal or an endpoint which the engagement holds. One is taken where it is a sentence of the brief and names such a value, and the marker keeps it. The journal and the log of each reading give the count that the [Settings page](web.md#the-client-and-the-api) shows: how many of how many sentences the planner alone reads, and how many more only name something.

### Bans against the harness's scans

A ban in words reaches the sessions, which read it in their prompts. The scans that the harness starts read settings alone, so the same reading holds every ban, those of the brief and those of `roe.prohibited`, against a catalogue of the pipelines: the name of each, what it does and whom it contacts ([ADR-0069](../adr/0069-a-ban-in-words-is-read-against-the-harnesss-scans.md)).

- A ban that forbids a pipeline whole puts it on `roe.scan.never`, on top of the list in force. Nobody is asked, and the journal and the run's log name the pipeline with the sentence.
- A ban that forbids one in part, or may forbid one, is put to the operator at the `intake` ask with the pipelines it may concern. So is one that the model wrote and no text holds.
- A ban that concerns no pipeline is recorded for the sessions and asks nothing.

The marker `.brief-intake.json` keeps each pair of a pipeline, or a setting, and a sentence that was applied. A pair is applied once, so a pipeline the operator takes off the list stays off it until another ban forbids it. The marker also keeps a digest of all that was read. The bans are read again when the brief, `roe.prohibited` or the catalogue changed, on an engagement without a brief too. Where the brief itself did not change, nothing but its bans is taken from the second reading. Both count as read only once the `intake` ask is recorded: where the ledger refuses the ask the start ends, and the next one reads the brief again and puts the same to the operator.

Where a brief or a ban stands and no valid reading came of it, the same ask says so and lists the pipelines that would start. It also names the heading or sentence of a brief longer than the planner is handed from which on nothing was read. An approval holds for exactly these texts, and after a denial the next start reads and asks again. In `ctf` mode neither is asked, and the log says it. A kind of work whose checklists have the harness run no pipeline, such as a code audit, is not asked about unread bans. The brief that `magi new` writes holds no ban until the operator adds a line.

*In the code:* `engagement/intake.py` (`Texts`, `IntakeSetting`, `_merge_settings`, `_in_its_words`, `named`, `_Pairs`, `_merge_bans`, `unread_brief`, `Laid`, `mark`), `engagement/briefmarks.py` (`marked`), `engagement/settings.py` (`changed`, `READERS`), `engagement/loader.py` (`catalogue`), `coordinator/startup.py` (`_brief_orders`, `_dropped_orders`, `_unread`, `_bans_unread`), `coordinator/targets.py` (`rows_named`), `runtime/prompt.py` (`roe_block`), `coordinator/gate_kinds.py` (`intake_gate`, `unread_gate`, `_decide_intake`).

### The preflight

The preflight looks at what the workers will depend on, once per run start and before any of them. A kind of work that contacts nothing has none.

- **Reach.** For the first 32 scope entries with a network target, it reads the route the pod takes and tries one connection to a port known to be open. The result is journaled and blocks nothing, but a pod that cannot be asked for its routes is a failed check.
- **Source address.** It notes from which address the pod leaves. With `roe.egress_allow` set, any other address is a failed check. A private address may be translated before a target sees it: where the list holds public addresses alone, the journal says that the address the target sees is not known here, and nothing fails.
- **Gateway.** With `pod.gateway` set, it reads the state the pod's gateway writes and asks the pod where it stands. Each of these is a failed check, in the words of the pod's status: the gateway is down or not ready, it has no rules or closed on old ones, it follows another mode than `pod.gateway` sets, its resolver, its proxy or the VPN that `pod.vpn` asks for is not up, the pod is on another network or has no default route, the scope holds an IPv6 entry, which nothing routes there. The source address above is then the gateway's on its route to the target, not the pod's. One line of the journal tells what differs behind a gateway that only records.
- **No gateway.** Where the file does not name `pod.gateway`, the owner's file asks for one and the kind of work contacts a remote target, one line of the journal and the log says that none stands before the pod, and how one is set up. It is no failed check.
- **Side container.** Where the kind of work contacts a target, it looks whether the container for a target's code stands beside the pod and has no network. One that is missing or not apart is a failed check.
- **Accounts.** With `roe.login_check` set, it logs in once with each provided password account the check covers. An account for which the limit on logins leaves none is left out, and the journal says so. An account that does not log in is a failed check, and no row uses it until a later check logs it in. A login that gave no clear answer is a failed check too, but the account stays usable. The ledger keeps what came of each login that got an answer, as an outcome at the form's service. An entry added while the run goes is installed and logged in by the next pass, through the same two steps. It is recorded out of use before its login goes out and stays so unless it logs in; no gate opens on the run, since that would hold every start, and the journal tells the failure. Where the form gives no verdict, or the window closes before the login, it stays out of use too until the next start or an approved question for accounts, and the journal says why. A pass never logs in an account the ledger holds, except one that an approved ask for accounts names as not logged in ([`gates.md`](gates.md#the-question-for-accounts)).

It also journals how many test accounts each live host has, for the first 32 hosts. All failed checks go to the operator in one ask: approving goes on as things are, denying stops the run. The same failures are not asked about again at the next start once they were approved.

*In the code:* `coordinator/startup.py` (`refusal`, `rehydrate`, `intake_brief`, `install_provided_creds`), `coordinator/preflight.py` (`check_accounts`), `coordinator/accounts.py` (`given`), `coordinator/loop.py` (`Coordinator._start`, `_intake`, `_await_ask`, `_await_preflight`), `coordinator/lock.py` (`CoordinatorLock`), `engagement/intake.py` (`apply_intake`), `coordinator/planner.py` (`LlmPlanner.intake`), `coordinator/seeding.py` (`seed`), `runtime/prompt.py` (`check_content`).

## While it ticks

A pass does its work in a fixed order. It ends pod work that was given up; reloads the settings; plans the stages the planner wrote; applies the operator's commands and the gate policy; meets the conditions that the ledger now shows and reopens rows that something new concerns; starts the reviews that are owed; opens and closes the steps of the checklists and closes the rows whose work is done; opens the rows that are missing; starts the harness's pipelines and the helpers; wakes the planner; sees whether the run is over; and at last fills the free handler slots from the ranking ([`tracks.md`](tracks.md#which-row-goes-next)). It does not wait for any session to end. Reviews, helpers, scouts and handlers run side by side, and a later pass records what each came to.

A beat runs every three seconds between and beside the passes. It reloads `harness.yaml`, writes the heartbeat, reads the operator's commands and cuts what they tell it to cut, so that a cancel does not wait for a long pass.

A pass that changes nothing costs little: the expensive steps run only when a part of the ledger they read has changed, and every four minutes over everything. The checklists of all rows are then read in slices, a few rows at each pass and all within a minute, since the calls of the workers wait while a pass works; the first pass, the one before the run ends and one that comes after a long wait read them at once.

### What holds a start

Whether a session may start now is decided in one place, the *admission*, for the handler, scout, helper, reviewer and planner sessions alike. Two starts do not ask it: close-out decides itself about its reporters, and the short probe that tests a failed binding again is held back by a stop alone. The table says which condition refuses what:

| Condition | Refuses |
|---|---|
| the operator stopped the run | everything |
| the operator finished the engagement | everything but close-out and the planner's answers to him |
| all goals are met | new stages, scouts and research; what settles finished work still starts |
| the rules of engagement allow no work now | everything but the planner's answers to the operator |
| the run's spend is at its ceiling | everything but close-out, the planner's answers and the first scout of a row the operator did not pick |
| `roe.depth` is `recon` | handler stages, helpers and research |

For a row, the admission also refuses a stage, a scout and a helper while the harness runs the row's first look, and a stage while its scout is still to come ([`stages.md`](stages.md#the-first-look)).

Two more limits concern handlers only. While a gate on the run itself is open, such as a checkpoint or a cost ceiling, no row gets a free handler slot; reviews, scouts, helpers and a consolidation go on. `--max-spawns` limits how many stages and fresh handler sessions the run may begin; once it is spent, a row can only go on with its stage in course or with a revise stage.

### Pipelines and the planner

The harness follows every pipeline it started. A pipeline is killed when it has run for `coordinator.pipeline_wall_seconds` (12 hours) or has written nothing for `coordinator.pipeline_quiet_seconds` (3 hours).

When the planner's session is on, a pass also starts its next turn if the operator wrote to it or the ledger gained a record that calls for it, some of them only after a pause ([`sessions.md`](sessions.md#the-planners-session)). Only three things wait for that turn: the rows that need its reading, the question the run asks at a standstill, and the end of the run.

### Leaving the loop

When the loop ends, the coordinator lets handlers, scouts and reviews finish for 300 seconds and then cancels what still runs. A session has limits of its own ([`sessions.md`](sessions.md#limiters)). Apart from those, the coordinator cuts one during the run for these reasons: `stop --now`; the operator cancelled, held, set aside or closed its row; its total time is over; the rules of engagement closed the window and their grace is over; or the operator's finish or the end of the run has used up its waiting time.

*In the code:* `coordinator/loop.py` (`Coordinator.tick`, `pulse`, `_prepare`, `_gate_phase`, `react`, `drain`, `wake_planner`), `coordinator/passes.py`, `coordinator/admission.py` (`refusal`), `state/holds.py` (`REFUSES`), `coordinator/policy.py` (`coordinator_gate_pending`), `coordinator/driver.py` (`_past`), `coordinator/reconcile.py` (`cuts`).

## How a run ends

A run works toward its *goals*, the results the operator wants, kept in the ledger ([`ledger.md`](ledger.md)). Those of the brief and of the kind of work stand from the start. The planner adds goals from what the run finds, each with the record it rests on, at most three of them open at once. Of these, only one that the operator confirmed, reworded or reopened himself counts for the phase, and in `ctf` none does until he takes it up. Elsewhere the run asks him about each and waits for no answer ([`gates.md`](gates.md#asks-of-the-run)). It is in one of three phases:

- **Working**: a goal that counts is unmet, or none is in force. Anything may start.
- **Settling**: at least one goal that counts is in force and all of them are met. No new work starts. Sessions in flight go on, and what finished work still owes is done: records, revisions, consolidation and, where the target owner's file says `cleanup_at_end: remove`, cleanup.
- **Finishing**: the operator said `finish`. No work starts any more, whatever the goals, except close-out and the planner's answers; what runs is waited for a while and then cut. `finish-withdraw` takes the finish back.

Settling and finishing lead to close-out, which writes the documents. The run then ends in one of four states, recorded once with the reason:

| End state | When |
|---|---|
| `done` | close-out ran to its end |
| `paused` | the run needs a decision or a change from the operator, or a condition that may still come: an ask, a standstill, a window that never reopens, a runner that stays down, a test account another row holds. A `--once` run ends so too |
| `stopped` | the operator stopped it, or it left work or a document unfinished that the next run takes up. A spent `--max-spawns` with goals unmet ends it so too, or `paused` when a gate is also open |
| `interrupted` | the run raised an error, or its process was interrupted or killed |

A stop before close-out skips it, and the next run goes on where this one left off. A stop during close-out lets it promote what is written.

### Waiting for the operator

An attended run waits at an ask. An unattended one (`--no-wait`, or the mode `auto`) ends `paused` at a gate its policy leaves to the operator, at some at once and at others when nothing else can run ([`gates.md`](gates.md#unattended)).

When a pass finds nothing to start, nothing in flight and nothing that may still come, while the run is still working toward its goals, the run is at a *standstill*. It asks the operator, naming the goals that are unmet and why each open row takes no handler. He can finish, stop, or change something, such as a goal, a hold or a budget. Where the planner's directives take effect, it is given a turn before the question is put.

### An inventory run

Where hosts become targets only when they are promoted from the inventory, the mapping can be complete while many hosts still wait for a decision. The run then opens an `inventory` ask before it closes out ([`gates.md`](gates.md#asks-of-the-run)). The operator can promote hosts, which gives it new work, or let it close out with the rest untested.

### A run bound to one row

`magi run --row ROW` works one row and its tracks, to try a target without starting the rest. Only that row's stages, scout and helpers start. There is no planner and no close-out. The run ends `paused` once the row has nothing more to do or the starts it is allowed are spent, and its log says why. Unless `--max-spawns` says otherwise, it is allowed one.

*In the code:* `coordinator/loop.py` (`Coordinator._closes_out`, `_finishing`, `_wait_or_stop`, `_standstill_end`, `_record_end`), `state/goals.py` (`phase`, `closes_out`), `coordinator/gates.py` (`awaited`, `end_hold`, `inventory_checkpoint`), `coordinator/gate_kinds.py` (`ask_standstill`), `coordinator/admission.py` (`bound`), `coordinator/startup.py` (`check_row`).

## Consolidation

Consolidation looks at a repository as a whole after its audit surfaces were worked apart. It is one handler stage on the repository's row. The handler joins accepted findings into attack chains, looks in the ledger's records for what meets a judgement that a dead end waits for, and confirms or refutes the dead ends that are still claims.

The row owes the stage when all its surfaces are done, or the row itself is where it has none, and there is something to combine: two accepted findings, or a dead end that is still a claim or has a condition. It is started when the run settles, once no handler runs and no review or revision is left. The row then keeps a mark of the evidence the stage covered, so it is owed again only for something new.

It says nothing about coverage, so its hand-back carries no verdict. If no binding can run it, the row is held for the operator, and the debrief names the consolidation as still owed. Where the planner may open surfaces, it can also open one to look for a way to meet a condition that an accepted finding or a dead end of critical or high severity depends on, once every other surface has had its first handler.

*In the code:* `coordinator/policy.py` (`consolidation_owed`, `consolidation_evidence`), `coordinator/stages.py` (`consolidate`, `consolidation_stage`, `_consolidated`).

## Close-out

Close-out writes the run's documents. It first makes sure they rest on finished work: it ends the pod work, checks that the proof behind each accepted finding is unchanged, and runs the reviews that are still owed. If a review waits for the operator, an attended run waits for his answer, and an unattended one stops before close-out. If the answer leaves work to do, the run goes back to its passes first, unless the operator has finished the engagement.

The set of documents is `analysis.md` and those the kind of work declares under `deliverables:` in `content/work/<kind>.yaml`. Most are of one of two sorts. A *written* document is composed by a reporter session from a template. A *view* is rendered by the harness from the ledger.

| Kind of work | Written, beside `analysis.md` | Views |
|---|---|---|
| flag hunt | `writeup.md` | none |
| OSINT | `dossier.md` | none |
| code audit | `report.md` | `ledger.md` |
| pentest, external surface, red team | none | `executive-summary.md`, `report.md`, `inventory.md`, `ledger.md` |
| bug bounty | `deliverables/index.md`, `deliverables/<finding id>.md` for each candidate finding | `inventory.md` |

Documents are produced side by side, up to 4 at a time. Each written one has a reporter session of its own. Every document that holds a reporter's text is reviewed, in two rounds at most, and may ship under a banner that says how its review ended; [`reviews.md`](reviews.md#deliverable-review) has the rules.

Promotion copies a document into the engagement directory. For a written document that is the text read from the pod when its reporter finished, not whatever the pod holds later; a view is rendered again. Where the target owner gates secrets, each text is first searched for anything that looks like a secret and for the values of the registered credentials. Elsewhere only a document for a client is searched, and only for those values. A document that holds one is not promoted. The close-out names to the operator the credentials it could not search for, a password of a few letters for example. A code audit also copies the evidence files that a promoted document cites, each searched as a text for a client.

Close-out ends the run `done` once it has gone through all documents, even if one was refused because it would show a client an internal name, or no reporter wrote it; the debrief says so. It ends it `stopped` when a review was cancelled or is still owed, when a document could not be promoted because of a secret, an unreadable pod or finding numbers that have changed since it was written, when the rules of engagement closed the window, or when the operator's stop cut it short; the next run closes out again.

`debrief.md` is written for the operator at the end. It says how each document's review came out, then what the ledger holds: findings, what was not tested and why, sessions and usage, the operator's decisions, breached [run invariants](#run-invariants-and-the-run-account) and the [run metrics](#run-metrics). A run that pauses at a standstill with only held targets left writes a debrief too.

*In the code:* `coordinator/closeout.py` (`closeout`, `_deliver`, `_track`, `_promote`, `_close_end`, `write_debrief`), `engagement/deliverables.py` (`deliverable_set`, `Doc`), `coordinator/reviews.py` (`Reviews.promote`, `hold_proofs`), `state/views/debrief.py`, `content/work/`.

### Views

There are four views. The executive summary and the technical report are for the client. The ledger document is internal: it is the key that leads from each number in the report to the records behind it. The inventory lists the hosts of a wide scope in the order to look at them, what looks wrong on them and what the mapping left open.

Counts, tables, proof grades and reproduction steps come from the ledger. The prose comes from one reporter session, which records a description, the business risk and two remedies for each accepted finding (`record_report`) and an executive summary (`record_summary`). It writes no file. A view that lacks such a text is sent back, and the text is recorded in the next round if there is one.

The attack chain in the technical report and in the ledger document is the [ways](ledger.md#ways) to each [end](ledger.md#ends), a table a way: step, place, technique and finding. A step that no review confirms is told by that alone, and a start that code worked out, or that nobody recorded, is said to be so. The client reads of a secret its kind, its account and where it was found, and never its reference. Links of an older ledger, which join nothing, stand in a table of their own.

Findings are numbered `V-01` onwards when the view is rendered: demonstrated ones first, then by severity and by proof grade. The way to reproduce a finding is the command of the job that proved it, as the ledger recorded the job's start. The pod's own copy of the script is never used. A proof that was not checked, or whose job the ledger did not see start, has no command, and the document says so.

A document for a client must show no internal name: no ledger id (of a finding, a facet or a dead end, for example), no job id, no `evidence/` path of the pod and not the engagement's slug. In a view, a minor detail that holds one is replaced by a note; anywhere else the whole view is refused. The same rule refuses a reporter's written text.

The operator can render a different selection at any time with `report render`: a minimum severity or proof grade, or one entry for each occurrence. The result goes to `renders/` and replaces no promoted document. It passes the search a promoted text passes, and nothing is written when it holds a credential's value.

*In the code:* `engagement/render/` (`render`, `Selection`, `model.build`, `client.py`, `inventory.py`), `state/internal_names.py`, `state/report.py`, `commands/ops.py` (`report render`).

### Bug bounty reports

A bug bounty gets one report for each candidate: an accepted finding rated at least `deliverable.min_severity` (`low` by default). `deliverable.platform` chooses the template, `generic`, `hackerone`, `yeswehack` or `bugcrowd`. The other accepted findings are listed in an appendix of the index, which is written after the reports.

Whether the program accepts a class of finding is for the reporter to judge, from the list in `roe.ineligible`. It says no by finishing without attempting the report. The harness does not ask why: a report left that way gets no review and no file, and its finding goes to the appendix.

*In the code:* `engagement/deliverables.py` (`candidates`), `coordinator/closeout.py` (`_appendix`, `_listed`), `content/work/bug-bounty/`.

## Run metrics

The run metrics say what a run cost and where its time went. They are computed from the ledger each time they are read and stored nowhere. `magi state metrics` prints them as JSON. They cover:

- **Counts**: targets, findings, goals, sessions, resumes, stages, helpers, attempts, refusals by models, moves to another binding, and the planner's turns.
- **Tokens and cost** for each binding and role, with the share the provider read from its cache. A *cache miss* is a call that got less than half of what it sent again from the cache.
- **Context**: how much of a role's input is the opening of its sessions, sent again with each call, and how many calls were at or over the context line. A role without one usage record per call has no such figures; they are left out, not estimated.
- **Tool results**: for each role, how many calls to the harness's tools were answered, refused or failed, and for each tool how many it refused.
- **Time**: how long no session ran, and how long each kind of gate waited for the operator. Decisions the gate policy took are not counted.

*In the code:* `state/metrics.py` (`metrics`), `state/runs.py`, `mcp/worker.py` (`CallTally`), `state/gates.py` (`waits`), `cli/common.py` (`run_metrics`).

## Run invariants and the run account

A run has properties that must hold however it went, for example that no finished work is lost. The run invariants check a recorded ledger for them, also while the run is live. [`docs/run-properties.md`](../run-properties.md) states each property and the limits of its check. `magi state invariants` prints every one with its breaches, and the debrief lists the breached ones. A breach is a report: it fails nothing and stops nothing.

The run account, `magi state account`, shows where the run's time, its spend and the operator's attention went: when each result was reached and at what cost, what the sessions came to, how long the gates took. The debrief ends with it. Both read only the ledger and the run tables.

A result of the account is a *milestone*: a step a worker achieved, or a finding a review accepted. A goal's milestone is the first achieved step that names it, also where the worker names the goal on that step later. A step names one goal at most, so a brief that states two goals gives two, which can be told apart from one run to the next. The time up to a milestone is the time a run was live, without the hours between a paused run and the next. A run without a record of its start counts those hours too, and so do the hours between a killed run and the next.

*In the code:* `state/invariants.py` (`INVARIANTS`, `recorded`), `state/account.py` (`account`, `milestones`, `live_s`), `cli/state_cmd.py`.

## Rules of engagement

The rules of engagement are the client's limits on testing, `roe` in `engagement.yaml`. Every worker session reads them in its first message. Those a clock or a counter can check are enforced by the harness as well.

**The window.** `roe.window` and `roe.blackout` say when testing is allowed. Outside those hours every tool that reaches a target refuses, and no worker session starts. Handlers are asked to hand back; what still runs on a row after 300 seconds is cut, and its pod work is ended. The run then waits, and answers the operator meanwhile, until the window opens. If it never will, the run ends `paused`.

**The rate.** `roe.rate_limit_rps` is one budget for the whole engagement. Each command line that contacts a target takes one unit of it, and a line that finds none is refused with the time to wait. The budget counts command lines, not packets: a single scan can send much more, and only its own rate flags limit it. The pipelines and the harness's checks take their share differently. Together they get at most half of the rate, each one a fixed part for as long as its job lives, which its tools' rate flags are set to; workers' command lines have the rest. Below 2 requests a second there is no such part, and no pipeline that contacts a target runs. One that only asks a name server takes no part and always may.

**What the client reads of them.** The technical report has a section on the rules that is rendered from the ledger, and no session writes any of it. It puts each rule under one of three heads. *Enforced* gives what MAGI does about the rule and how often it refused, asked or paused: for the scope, the hours, the depth, the refused kinds of step, the steps that need a decision, the reserved accounts, the forbidden pages, the rate and the scans ruled out. *Counted* gives the logins, with the most that one account took, in a window of the engagement's limit or, without one, in the whole of the work, and what the count does not see. *In words alone* lists the sentences of `roe.prohibited`, as they were written. The section never says that a rule was kept, because no record shows that.

The other lists in words stay out of the report, and so do the standing orders, those read from the brief among them: they hold hints for the work and the operator's own remarks. A rule that was never set, and a kind of decision that nobody was asked for, are left out as well. The text calls MAGI the testing system, since no document of a client's names it.

The numbers are of the whole engagement. A refusal that opens no gate leaves an event, `rule.refused`, the first time a rule stops a call of a session; it names the rule and nothing of the call. So the report counts sessions, and those of the reviewers, the reporter and the harness's own scans are not among them. A rule stands as it last did while the work ran, and the section says when it was changed or lifted meanwhile. A request that closed before anyone decided it counts as one that got no answer. Behind a gateway the section adds what the gateway recorded and refused, as far back as its files go; for the time without one it says that nobody observed the network. For the time under a version of MAGI that recorded less it says that the numbers can be too low.

*In the code:* `state/engagement_rules.py`, `engagement/render/client.py` (`_rules`), `mcp/worker.py` (`WorkerContext.by_rule`, `ruled_out`), `exec/gateway_report.py` (`network`), `runtime/prompt.py` (`roe_block`), `coordinator/loop.py` (`Coordinator._roe_gate`, `_await_roe_window`), `mcp/worker.py` (the check before a call), `state/holds.py`, `exec/ratebucket.py` (`RateBucket`, `pipeline_share`), `coordinator/driver.py` (`take_shares`).

## Liveness

Many commands have to know whether a run is live on an engagement: a start must refuse, a stop needs a coordinator to read it, and an engagement in use cannot be archived. One function answers for all of them. A run is live when any of these holds:

- its heartbeat says `starting` or `running` and is less than 30 seconds old;
- a coordinator holds the engagement's lock, even if it has stopped writing its heartbeat;
- a `magi run` process names the engagement.

`stop` and `cancel` are records in the ledger, which the live coordinator reads at its next beat. A stop is meant for the run that is live when it is given, and a later run does not apply it. Only a run that is known by its process alone cannot be named, and then the next run may read the stop. `stop --signal` is the fallback for a coordinator that no longer reads: it signals the process, but only on the host where that process is known to run.

Before the containers are rebuilt or restarted, `magi runtime live` and the guards of those operations also look for `magi run` processes in the core container. A process table they cannot read counts as a live run. They name a `magi turns` process there too, since a rebuild would cut the answer it is writing. It is no run: the engagement it answers can be archived or started once its turn has ended. One that a `magi web` on the host started is not in that table.

*In the code:* `engagement/layout.py` (`live_run`, `coordinator_live`), `commands/runs.py` (`RunManager`), `coordinator/commands.py`, `runtime/updates.py` (`live_runs`).

*Read next:* [`stages.md`](stages.md), [`reviews.md`](reviews.md).
