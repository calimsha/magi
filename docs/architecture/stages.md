# Stages, hand-backs and progress

A handler works its row, one target of the engagement, in stages. A *stage* is an objective with a stop condition. It ends with a *hand-back*, the record in which the worker says what it did and what should come next. Between two stages the coordinator decides what the row runs next, from the ledger alone: what the hand-back named, what the planner or the operator wrote, or what the row still owes.

This file explains where a stage comes from, what must be true before it starts, how progress and attempts are counted, and what the unusual hand-backs do. How a session is resumed or replaced is in [`sessions.md`](sessions.md).

## Stages and sessions

A stage and a session are different things. A stage may need several sessions, when one is retired or breaks off, and a session may work several stages, when it is resumed for the next. The ledger ties them together: the start record that begins a stage marks it, and later starts go on with that stage until a hand-back ends it.

![A host from the scope to covered: the first look, stage by stage, and what a hand-back brings](../images/host.svg)

Some stages are not about the target's coverage. They settle something the row owes, and the code calls them stages *aside*: the revise stage, the consolidation stage, the owed-records stage and the cleanup stage. The repair stage is one too, though what it settles is owed to other rows: it brings back the tunnel they are worked through. A stage aside does not replace the row's own stage; when it ends, the row's own work goes on where it was.

A worker session is given two texts. The *system prompt* holds the shared rules and the role's own, with the parts left out that do not concern the session, by its role, its kind of row, its assignment or the kind of work. The *first message* holds the objective, the stop condition, the skill files and the row's brief, which is written from the ledger. The coordinator checks the files these texts come from when the run starts and again whenever one changes, and one that no longer reads stops the run. Skill files are read when a session starts, and one that is missing is only named to it.

*In the code:* `runtime/prompt.py` (`build_system_prompt`, `build_first_message`, `text_for`, `check_content`), `coordinator/owed.py` (`Kind`), `state/steers.py` (`course`, `aside`), `state/views/spawn.py`.

## Steps

What a row must settle is recorded as *facets* on it: questions that each end with an answer, a try or a ruling. Most facets are steps. A step comes from a checklist in the content, which says what to do, what it is about and what closes it ([`../engagement-files.md`](../engagement-files.md#the-checklists-a-row-is-held-to)).

When the ledger or the content has changed, the coordinator compares the checklists with the rows. It opens a step once for each subject: once for each port, for instance, or for each type of business object the map names. A subject whose key reads as a secret or is too long is kept under a digest, so it holds back no other step of its row. Words that read as a secret say only that they are withheld where the target's owner gates secrets, and an account's name does so on every engagement. A step whose condition no longer holds, or whose declaration left the content, is withdrawn while nobody has answered it. One that is closed or ruled out stays, with its answer, after its port closed or its product was replaced; if it is reopened then, the next comparison withdraws it. Steps about a host belong to the host's own row, whichever of its rows found the port or gained the account ([`tracks.md`](tracks.md#a-hosts-rows)).

A port that is open on another address the host holds is a step of its own on the same row, and its subject names the address: `10.0.1.5:443/tcp` beside the host's own `443/tcp`. Once such an address becomes a row of its own, its steps are that row's.

A step about a row as a whole opens with its phase. Recon opens at once, foothold at the first attempt, post-exploitation when a first account runs commands on the host, or holds the right the step names, and any other phase at the first hand-back that states a verdict. A host row that was closed is reopened when a step would open about a port, product, domain or account that is new to it.

A step about an account names the right it is for: that the account logs in, runs commands or administers. It also names the place, which is the host, a service of it or the directory the host serves, and without one any place on the host will do ([`ledger.md`](ledger.md#credentials-and-accounts) tells what a right is). An account that runs commands or administers there has steps of its own. Accounts that only log in share the steps of the credential they first got in with, so a sprayed password leaves one step and not thirty. The step's label names them all, and follows as others join, which neither opens an answered step again nor reopens a closed row. One of them that is later seen to run commands leaves the shared step for its own.

A login that no recorded credential did opens no step until the credential is recorded, unless a tool showed an administrator. A tool's refusal of a login that worked before withdraws nothing, since it only puts the right in doubt. A session's word that the login is refused ends the right, and so do a denied credential and a rejected finding. The steps it opened are then withdrawn like any other whose condition went.

After a login the coordinator reads the rows of the host it names, under every name, and those that serve the directory of its realm. The pass over the whole ledger, every four minutes, reads all rows, a few at a time, and logs what it had to add. So no row, a new one included, goes unread for more than five minutes.

A step closes as its checklist says: by an answer with its evidence, by a record in the ledger, by an attempt, or by the result of a pipeline.

*In the code:* `skills/checklists.py`, `coordinator/checklists.py` (`scan`, `PER`, `subjects`, `_reopening`), `state/access.py` (`held`, `Held`, `account_key`), `state/facets.py` (`settled`, `states`, `subject_key`, `subject_words`).

## The first look

Many recon steps name a *pipeline*, a fixed series of commands the harness runs itself. A host's first look is what these runs find before any model is asked. No stage, scout or helper of a row starts while one of its recon runs is still to come or going; only the coordinator's own product lookups do. Two runs go aside, because they can be slow: the scan of common UDP ports and the look for virtual hosts. No session waits for them and they start after the others where places are short, but the row does not close before they end.

The look for virtual hosts asks each web port of a host whose domain is known for some 5,000 names. A name the port answers in a way of its own is a find, but for the name the other runs ask that port by. A find opens no step of its own: the look's step stays open, and a session of the row says which of the names are sites. A row that is an address is asked by its address, so a site under a hostname the map already holds is a find there too.

Each pass starts the runs that rows owe, at most `budgets.max_concurrent_handlers` at once over all rows, and recon first. Runs of one row go side by side, unless one is declared to follow another. When a run ends, the checklists are read again, so a port it found gets its own runs at once.

A run that succeeded closes its step with what its tables say, and the row's sessions read those tables in their brief. A run that failed twice in a row, or that could not start, leaves a host's step to the handler, with the reason. A run during which the pod's gateway was down or let nothing through counts as failed, and so does a look-up of names that got an answer for none of their domains. A run that succeeded for a host is not made again: a step reopened after it is a session's to answer. One the gateway kept off some hosts is the exception: it is made again once the gateway opens all of them, a private address behind a VPN only while the VPN is up. So is one whose way there broke while it ran ([below](#a-row-whose-tunnel-is-down)).

Not every pipeline may start. The pipelines of a host's own row need `roe.depth: testing`, and so do the few that try a login on a whole range. Under `recon` a step that waits for such a run holds up nothing. One that tries default credentials also waits for the operator's approval. A pipeline that signs in with an account the run holds is never the harness's to start, only a handler's ([`worker-tools.md`](worker-tools.md#pipelines)). The step a host's row owes for each account names three of them: the listing, the comparison with the other accounts and the probe. The handler answers it from the comparison's table and records the leads.

The row of a range, of a domain or of the hosts the scope names is a *seed*: where targets are admitted from an inventory, its steps are the runs that build that inventory, and where targets come from the map a private network has the sweep alone. Discovery runs start with the row, before its first scout: the public sources, the web archives and the sign-in service asked for a domain's names, the sweep of a private network. Three of them wait for the operator's settings. Names are guessed where `brute_force` lets it, a search engine is asked once its key is set, and public code is searched once an organization of the client is listed. No step opens for one he did not ask for, and one he asked for that lacks its token is told as failed. The search of public code goes aside, as it may take an hour: neither a scout nor the reading of the hosts waits for it, only the row's close. The runs that scan what was found start once the row has reached the last stage of its inventory. Each step of a seed closes with its run, whatever came of it, and the outcome is recorded as the result, a failure or a refusal ([ADR-0058](../adr/0058-a-seeds-census-is-the-declared-steps-of-its-row.md)). The operator can ask for a run again with `facet reopen`.

A check for default logins that waits for the operator holds nothing: the seed's row closes beside the question ([`gates.md`](gates.md#the-pipeline-gate)).

*In the code:* `coordinator/driver.py` (`step`, `drive`, `refusal`, `holds`), `exec/pipelines.py`, `exec/fetchers.py` (`sources`), `content/pipelines/`, `coordinator/admission.py` (`refusal`), `state/facets.py` (`ran`, `driven`).

## The scout

A scout maps a target before a handler works on it. Only some rows have one: a range, a domain or the list of named hosts, a repository, and a host the operator picked in a run that only looks ([`tracks.md`](tracks.md#a-picked-host)). A host that is a target has none; its handler starts as soon as the first look is over, and reads in its brief what the runs left.

What the scout of a range or a domain does depends on how hosts become targets ([`scope.md`](scope.md#admission-and-promotion)). Where they are admitted from the map, one scout maps the row once the sweep of a private range is over. A wildcard's row is then split into a row for each mapped host. The hosts of a range get their rows as they are recorded, before the scout ends and after. Past 256 the operator is asked first, and the hosts that have their rows are worked meanwhile. The row of a range closes as `enumerated` once its scout is over and no host of it still waits for a row. Where the operator leaves the hosts past the bound out, the range is set aside instead, and their number is listed as not tested. A lead on a range belongs to the row of the host it names, or of the host that holds this address. One that names no host with a row stays on the range, whose row is then set aside, as a split wildcard's is, and the lead is listed as not tested. Where they are admitted from an inventory, scouts first run the inventory's stages one after another, and the hosts found are then read in parts:

- Each pass cuts the hosts that have no reading yet into parts, for several scouts at once. A part holds 12 hosts, a group of hosts that look alike counting as one, and never more than 40.
- A scout reads what the runs stored about its hosts and records one line about each, the *reading*. It records readings for its own part only.
- A host is read again when a later scan adds a port or a fact to it. Hosts that an exclusion closed, that refused every page, or whose category is marked `skip` in `content/rank.yaml` are not read.
- A part in which no host got a reading counts as a failure, and the second in a row holds the row for the operator.

The reading waits for the row's runs, but for one that goes aside. The row closes once every host is read, no run is left and none of its gates is open. The planner, which reads all the readings together, is woken by that.

A scout whose runner was lost starts again once the runner is back. When a scout cannot run at all, an open row that no handler works, or one that is being scouted again, is held by a `fault` ask: a range's, and one that still owes its inventory. The hosts already known in a range are worked meanwhile. Any other row goes on with what is mapped.

*In the code:* `coordinator/seeding.py`, `coordinator/parts.py` (`cut`), `coordinator/tracking.py` (`inventory_owed`, `rescout_owed`), `state/rank.py` (`due`), `state/rows.py` (`takes_scout`).

## Where a stage comes from

What a row owes is a list of possible steps in a fixed order, and the row takes the first that applies. The default order is this; a kind of work can change it under `order`. A flag hunt and a red team put the owed records and the revise stage later. These two and an OSINT engagement leave out the review of the verdict, and a red team also the CVE stage.

| Name in `order.steps` | The row runs |
|---|---|
| `repair` | the repair of a tunnel that other rows wait for, when the row answers for it ([A row whose tunnel is down](#a-row-whose-tunnel-is-down)) |
| `records` | a stage that records what an earlier success still owes ([Owed records](#owed-records)) |
| `waited` | the stage a waiting hand-back named, once what it waited for is there |
| `told` | its stage in course, to read a gate's decision or another message that waits for it |
| `revise` | the drafts a reviewer sent back ([`reviews.md`](reviews.md#revise-stage)) |
| `directed` | the stage saved for it: the one its hand-back named, or the planner's or operator's |
| `course` | its stage in course, which a session left unfinished |
| `again` | the same stage, after a hand-back that waited or reported a refusal |
| `first` | its first stage |
| `cve` | the CVEs that are its to try ([`roles.md`](roles.md#the-cve-stage)) |
| `facets` | its open facets |
| `review`, `close` | no stage: the review of its verdict, then its close |
| `retry` | its own stage once more, when nothing above applies |
| `consolidation`, `cleanup` | what a finished row still owes at the end of the run ([`run.md`](run.md#consolidation)) |

Only one of these is stored in advance. A row has at most one saved next stage. A hand-back, the planner or the operator names it, and the coordinator can rewrite it in place, for instance to add a skill. The newest stands, except that the planner cannot replace the operator's. When the planner or the operator changes the stage a hand-back named, that stage is kept beneath the new one, and comes back when the operator clears the change. Everything else is worked out from the ledger when the row is about to start, so it is never out of date.

The first stage of a host's row is the `first_stage` of the kind of work, unless `coordinator.default_objectives` in `harness.yaml` names another. That decides its objective, its stop condition and its own skill pages. On a live target the pages of the services the map holds of the row come before those: of each open port by its service, its product and the web replies recorded there, of each product the map names, and of ports that are only open together where a known service runs. Each page is given once, in the map's order, and the whole is cut to the sixteen references a stage holds. A later stage for which nobody named a skill takes the same material, read from the map as the stage is made: at its start, or for one a hand-back left, in the pass after that hand-back. A service first seen while such a stage waits reaches its session by the steer. The row of a lead starts on its lead, and an audit surface on its class.

The stage for open facets takes the facet that ranks first: by the planner's rank, then the steps of the foothold, those of the recon, the leads and the other steps. A flag hunt and a red team put the leads earlier. A checklist step brings along the open steps of the same skill and phase, twelve at most; a lead is a stage alone. A step of the kind of work's own has no skill unless its reference names one, and its stage then has the material of the row's first stage.

### The planner's reading

A stage that the row's last hand-back named starts in the next pass with a free slot, and the planner reads the hand-back beside it. If the planner then thinks otherwise, it steers the running session. A stage it writes before the start takes the named one's place, and once the session runs it can write the next one at the hand-back, as for any row.

Where the planner may write stages, a row whose hand-back named none waits for it before it begins anything new, and so does a new row or one whose verdict was rejected. The wait begins with the record that left the row without a stage, and it ends when a planner turn has read that record, when a stage is written for the row, or after 300 seconds. In `supervised` mode a named stage waits as well, since the planner's answer is a card there. In every mode an open card with a stage for the row, which the planner may also propose when the operator writes to it, holds the row until the operator answers. Owed records, a revise stage and the delivery of a decision do not wait for the planner.

A stage can wait long for a free slot, and other rows of its host go on meanwhile. The start is never held for that. The planner sees the stage again in each turn that reads a record of the host, with its age and the findings, dead ends, credentials and achieved attempts recorded on the host since the stage was written or last answered. For a repository's surface the host is the repository. A credential counts for a host the first time a record names it there.

The planner cannot queue a row past such a gain. A `queue` that names the row is refused as a whole, and the refusal names each such row with the record to answer. Once the planner has kept, amended or replaced the stage, in the same turn if it likes, the queue passes. The operator's own stage refuses no queue, nor does one the planner cannot answer: its settings leave `stage` out, a card for the row waits for the operator, or a session of the row is at work.

*In the code:* `coordinator/owed.py` (`KINDS`, `step`, `read_first`, `awaited`), `engagement/profile.py` (`StepOrder`), `coordinator/stages.py` (`start_step`, `plan_stages`, `first_stage`, `facets_stage`), `state/triggers.py` (`pages`), `coordinator/directives.py` (`refuse_queue`), `state/wakes.py` (`saved`), `state/staged.py`, `state/fold/stages.py`, `state/facets.py` (`in_order`).

## Queued, held and started

A start passes these checks, in this order:

1. The run admits it: the run is not stopping, its rules of engagement and its spend allow work, and neither a scout nor the row's first look is still to come ([`run.md`](run.md#while-it-ticks)).
2. A binding of the handler's chain can be used; when none is left, the operator is asked. One whose runner is down is waited for.
3. The resume rule decides between the stored session and a fresh one ([`sessions.md`](sessions.md#resume)).
4. If the start does more than go on with a resumed session's stage, the run's spawn allowance and the three [holds](#holds-before-a-stage) are checked.
5. The test accounts the row needs are free, and are leased to it ([`tracks.md`](tracks.md#test-accounts)).

The start is then written to the ledger in one piece, with the leases and the change to the row's counters, and the session is opened from that record. If the coordinator dies in between, the next pass finds a start with no session and opens it, or gives it back when it may no longer run.

A repository's stages can also wait for toolchains ([`roles.md`](roles.md#tool-requests)).

*In the code:* `coordinator/stages.py` (`start`, `_record`, `compare`, `_open`, `withdraw`), `coordinator/admission.py` (`refusal`), `coordinator/memory.py` (`TargetMemory`, `Launch`).

## Progress

Progress means that the ledger holds something about the target it did not hold before, such as a port, a fact, a component, a finding, a dead end, a credential, a [right](ledger.md#credentials-and-accounts), an answered facet or an attempt that got somewhere. Repeating what is known, a failed try and a note are not progress. A stronger right of the same account at the same place is new, and another credential that gives a right the ledger holds is not. The coordinator compares what the ledger held for the row when a session opened with what it holds when the session ends.

Three counts follow from it, and any progress sets all but the third back to zero at once:

- The *spawn budget* counts the sessions that ended through the work itself, resumed ones included. A parked session does not count.
- The *stall count* counts the row's own stages that handed back with nothing new.
- The *no-progress count* does the same for the rule that moves a stuck row to a stronger model ([`sessions.md`](sessions.md#stuck-escalation)). It also counts retired sessions.

A hand-back that waits for something, that reports a refusal or that states `exhausted_budget` after a limit of the harness cut the session adds to neither of the last two. Within a session the same comparison is made at every record, and a session that keeps recording new things is not cut as stalled.

*In the code:* `state/progress.py` (`evidence`, `gained`), `coordinator/memory.py` (`TargetMemory.progressed`), `mcp/recording.py`, `mcp/budget.py`.

## Attempts and facets

A worker records each try with `record_attempt`, under the facet it was about, with an outcome:

| Outcome | Meaning | Counts as an attempt |
|---|---|---|
| `failed` | it did not work | yes |
| `structural` | it cannot work here, whatever is tried; closes the facet unless the worker says otherwise | no |
| `advanced` | a step forward that is not the goal yet | only past 12 advances on the row |
| `achieved` | it worked | no |

A facet also closes as exhausted when the worker says so, or after 5 tries. The row's counted attempts have a ceiling of their own ([Holds before a stage](#holds-before-a-stage)).

These limits steer the work and do not refuse the record: a try past a cap or on a closed facet is still recorded, and the reply says that the facet was closed. Only a facet that waits for a dead end's condition takes no further try, unless it succeeded. The operator's `reopen` of a row also reopens its exhausted facets, with their attempt counts kept; achieved ones stay closed.

When a hand-back states a coverage verdict, such as `clean`, the ledger does not always accept it. The row must have shown work, and the facets that block a close (steps and leads) must be settled. A verdict stated too early, while such a facet is open, is kept and takes effect once they are settled and nothing else is planned for the row. A verdict that rests only on facets ruled out is not taken either; the operator closes such a row.

*In the code:* `state/attempts.py`, `state/fold/handlers.py` (`record_attempt`'s fold, `uncarried`), `state/facets.py`, `state/fold/coverage.py` (`coverage.carry`), `coordinator/stages.py` (`carry_held`), `mcp/tools_ledger.py`.

## A row left with no plan

A hand-back may end a stage and name no next one, without a verdict. The row then takes whatever its order gives next: a CVE stage or a stage for open facets, for example, or, when nothing else applies, its own stage again. It does the last once in a row. The next hand-back that leaves nothing to do ends the row's work. A row that has only work waiting for a dead end's condition left has ended already and does not repeat its stage.

The work of a row is ended mainly in one of these cases, read from the ledger each time:

- it carries a verdict;
- no facet that blocks its close is left open, and those an attempt can close are closed, ruled out or dormant, with something of the row waiting for a dead end's condition or none of them achieved;
- too many hand-backs in a row left it with no plan.

It is not ended as long as a CVE stage or an open facet is still owed, a question is unanswered, or the hand-back is waiting. A row whose work is ended closes in the same pass if nothing else holds it, and that needs no session. The verdict review, owed records, a gate or an unread steer that is not the planner's would hold it. It closes under the verdict it carries, or as `exhausted_transient` when it was worked and has none.

*In the code:* `coordinator/owed.py` (`plan_owed`, `_Row.ended`, `ending`), `coordinator/stages.py` (`own_stage`, `close_settled`).

## Holds before a stage

Three limits stop a row that uses much and gives little. When a start meets one, a gate is opened that holds the row, and the operator answers with *go on* or *set aside* ([`gates.md`](gates.md#asks-that-hold-a-row)).

| Hold | Raised when |
|---|---|
| attempt ceiling, a `budget` gate | the counted attempts reach 12 and what was granted since |
| spawn budget, an `operator` gate | the spawn budget count reaches 8 |
| stall, an `operator` gate | the stall count reaches 3 |

Going on with a stage in a resumed session meets none of them, and neither do the revise, consolidation and cleanup stages, which settle finished work, nor the repair stage, which runs twice at most for each loss. The owed-records stage meets the first two.

A row with no usable binding left is held too: by a `blocked` ask when every model family refused its work, by a `fault` ask otherwise.

*In the code:* `coordinator/stages.py` (`brake`, `_no_binding`), `coordinator/gate_kinds.py` (`attempt_ceiling_gate`, `spawn_budget_gate`, `stall_gate`, `hold`), `state/attempts.py` (`attempt_ceiling`).

## Owed records

A success must leave its records behind. For everything achieved the row owes a finding, or a statement that there is none, and for every account that runs commands on the host its row owes five short facts about what the account can do. They are owed on live targets only, by the host's row and not by a lead's, whichever session gained the account. A fact answers for the account it names with its realm, so one about the host's own `admin` says nothing of a domain's. An account that no fact can name, because its name reads as a secret or cannot be written as one account, owes none, and the row's brief lists it, withheld where it reads as a secret.

A handler cannot hand back while its row owes such records, unless the hand-back is blocked, waits for something or reports a refusal, or comes in a wrap-up turn. What is still owed then is settled in a stage of its own, and the coordinator does not close the row before it is.

What came of a login is owed by the session that made it, not by the row. A handler, a scout or a helper hands back once each credential it used on a host has an outcome after the use ([`ledger.md`](ledger.md#credentials-and-accounts)), with the same exceptions. A handler and a screen helper also owe the accounts a tool showed logging in with no recorded credential, since they can record it. One refusal lists everything that is owed, and a single `record_outcome` call answers it; `unseen`, which says that nobody could tell, is an answer like any other. What a session leaves unanswered starts no stage and holds no row. The row's next brief and the planner's lens list it, with the right a refusal has put in doubt.

*In the code:* `state/obligations.py` (`owed`, `CHECKS`), `state/access.py` (`unanswered`, `use_lines`), `mcp/handback.py` (`_owing`), `coordinator/stages.py` (`owed_launch`).

## A decision kept back

A handler that asks for a gate waits a few seconds in the same call, since many gates are answered at once. If no answer comes, the call says that the gate is parked, and the session ends its turn and waits without using a model. The decision is enough to start the row's stage in course again. How it reaches a session, and why none is lost on the way, is told in [`gates.md`](gates.md#telling-the-session).

*In the code:* `state/inbox.py` (`due`), `coordinator/stages.py` (`due`).

## A blocked hand-back

A handler that cannot go on for a reason only the operator can remove hands back with `blocked_on`. The ledger opens the ask in the same write: a `choice` ask when the hand-back offers choices, else an `access` gate. The row is not held. It can still run a stage the hand-back named, a CVE stage or its open facets; it only does not repeat the same stage, and it does not close, until the answer is there. The answer reaches the row's next session.

An access is anything a step needs that the run does not hold, such as an account, a token, a route or a build of a program. It is asked for only where somebody is still to answer. Where the gate policy denies such asks, as on a lab, or the operator already answered this one with `not provided`, the hand-back is refused. The session then records what needs the access as a [dead end with a condition](#dead-ends), and hands back with the work that does without it or with its verdict. The row goes on with its open facets, or closes when only such dead ends are left, and it reopens when a record meets the condition. The same access asked for in other words is a new question to the operator.

A scout has no stage to go back to, so its `blocked_on` holds the row behind a `target-block` ask. On the row of a range, a domain or a list, a scout may instead name the one host that refuses it. That host and its group are then closed, and the row goes on.

*In the code:* `mcp/handback.py` (`_access_refusal`), `state/fold/gates.py`, `state/gate_ask.py` (`blocked_ask`, `not_provided`), `coordinator/owed.py` (`_Row.answer`), `coordinator/gate_kinds.py` (`target_block_gate`), `coordinator/seeding.py`.

## A hand-back that waits for a test account, a session, a port or a decision

A hand-back can also say with `waiting_for` that it waits for something the run itself will free:

- `account`: a test account that another row holds;
- `session`: the recorded login session of an account that allows only one;
- `port`: a port of the pod that the session was refused by its number, because another row holds it;
- `decision`: the answer to a gate of another row that also concerns this one.

The row then starts nothing of its own until that is there, and goes on with the stage the hand-back named, or the same one. Such a hand-back carries no verdict, ends no stage as spent and counts as no lack of progress, but its session does count toward the spawn budget. A waiting hand-back is refused when there is nothing to wait for.

A row that waited for a port starts with the port booked for it, in the same write as its start. Of several rows that wait for one, the row that waited longest is tried first. In the meantime, a session that is already running may book a freed port before them.

If a session ends without a hand-back while a gate of another row is pending on what it was refused, the harness records the wait for it.

*In the code:* `mcp/handback.py`, `state/leases.py` (`waiting`, `unmet`), `state/allocation.py` (`rank`), `coordinator/stages.py` (`account_leases`), `state/gate_ask.py`, `runtime/turnloop.py`.

## A row whose tunnel is down

A row that is worked through a tunnel needs more than itself to go on, and a session that finds its target silent cannot tell a dead host from a dead path. The coordinator can, since its look at the pod shows each network of a [support](sessions.md#pod-work) as up or down. While the path to a row's host is down the row starts nothing, and neither does the row of a range that lies behind it whole. A session that is already at work on it is told once, in a steer, that the path is down and who answers for it.

Such a session may still finish what it can read from the records, and a `clean` verdict or a finding counts as always. Two hand-backs say nothing about the target, though: one that states no verdict, and one that says timeouts stopped it, `exhausted_transient`. The harness records these as waiting for the support, whatever the session wrote, unless it is blocked on an ask, waits for something else, was refused by its model or ended a stage aside. The verdict is kept on record and not carried, so the row is not closed by it. It counts as no lack of progress, and the stage it named, or the same one, starts in the pass after the path is up again. No session can hand back this wait by itself. The scout of a range whose path is down as it ends closes nothing either: another runs once the path is up.

One row repairs the tunnel, the one that answers for its support, whether it is closed or not. Its repair is a stage aside that starts before every ranked row, and until it is done the row begins no stage of its own. A repair does not wait for what its row waits for: a row that is itself behind the tunnel can be given one, and its own stage goes on waiting. How the row is chosen, what its session may end and when a path is given up is told in [`sessions.md`](sessions.md#pod-work).

A scan of the harness is told apart in the same way, since one on a dead path ends well and reads every host as having no open port. It does not start while the path is down: it stays owed, and nothing is recorded as refused. A scan that was running when the path went down, or that ended since the look before the one that shows the loss, is marked as lost. So is one whose tunnel another job has replaced meanwhile. What a lost scan did see stays on the map, but what it did not find says nothing, and it is made again once the path is up. That happens once. If the path goes down under the second scan too, or if the operator ended the tunnel for good, the row goes on, and the scan stands among what was not tested. No session starts on the result of a scan through a tunnel before a look at the pod has told whether the path stood. A look that fails tells nothing, and the next one comes 30 seconds later. A run with nothing else to do waits for ten of them in a row, then pauses and names the rows that wait.

A scan goes by the path to what it is about. That can be another address of the row's host, such as a port found on the inner address of the machine the tunnel stands on, while the row itself needs no tunnel. It waits only where an open row waits for the same path, since a repair is given for those rows alone. Otherwise it goes, and is told as lost.

Only a row that lies behind a tunnel whole is treated so. A wider range that holds the tunnel's network is not behind it. Its scan goes on, and the part behind a dead tunnel reads as empty; the hosts already known there have rows and scans of their own. A row known by a name lies where the map says its addresses are, and it is behind tunnels only when all of them are. With one address outside it has another way and goes on, and where its addresses lie behind two tunnels, it waits while both are down.

The loss is known from the next look on, 30 seconds after it at most. A hand-back that comes before that look counts as it always does.

*In the code:* `state/supports.py` (`kept_back`, `run_waits`, `seen`), `state/rows.py` (`on_addresses`), `state/leases.py` (`start_wait`, `standing_waits`), `state/fold/handlers.py` (`_return_admit`, `uncarried`), `coordinator/stages.py` (`looked`, `look_comes`, `journal_waits`), `state/pipeline_runs.py` (`Run.cut`), `coordinator/driver.py` (`_waits`, `_asks`, `unlooked`), `coordinator/tracking.py` (`_rescouts`), `coordinator/repairs.py`.

## A stage kept for a live target

A handler that audits source code may name a next stage for the running application. If the scope order still holds that target back, the stage cannot run. It is kept on the row instead, the four newest at most, and the handler of the live target finds them listed in its brief once that target is worked.

*In the code:* `coordinator/stages.py` (`_kept_for_live`), `coordinator/memory.py` (`TargetMemory.keep_live`), `state/views/spawn.py`.

## A spent stage

A stage somebody wrote can come to nothing. If its session was given the operator's word, a decision or a steer, and still hands back with no next stage, no verdict that the ledger accepts, no refusal reported and nothing it waits for, the stage is *spent*. Running it again would only repeat it. Stages the harness derived itself are never spent, and neither are stages aside.

A spent stage never runs again. The ledger refuses any start that would, whatever the coordinator asks for, and the stored session is not resumed. The row takes what its order gives next, and where it would have repeated its own stage it runs its first stage again, in a fresh session. If the ledger refuses a start for any reason, nothing is recorded and the row is held by a `fault` ask.

*In the code:* `state/fold/handlers.py` (`starts_spent`, `_spawn_admit`, `_return_admit`), `state/fold/control.py`, `coordinator/stages.py` (`own_stage`, `_record`).

## What a restart rebuilds

A restarted coordinator reads everything it needs from the ledger and the sessions table. The saved next stage, the stage in course and the gates are records already. The row's counters and notes, such as the spawn budget count, the pending revise notes and the drafts not yet copied, are kept in the ledger too, in one record per row that is written together with whatever changed them.

The first pass settles every row that was active: a session that had ended is recorded as it ended, one that was cut is given back and its stage goes on, and a start whose session never opened is opened. A review that was running is owed again. Only a few things live in memory and are lost, such as the cool-down of a runner and the count of a review's failures in a row.

*In the code:* `coordinator/startup.py` (`rehydrate`), `coordinator/stages.py` (`compare`), `coordinator/memory.py`, `state/models.py` (`TargetMemoryKept`).

## Business object types

An application often cannot be tested in depth until it holds the objects its business is about, an order or an invoice for example. A worker records each type as a fact of the host, `object:<type>`, with one of four values: `named` (seen, not tried), `created`, `refused` (not allowed to this account's role) or `impossible` (cannot be created here). The newest result stands. The host's handler reads the list in its brief, and the planner in its view of the row. Rows of a repository have none; what the scout of a repository names is read by the host that runs its code.

On a web host each type opens a step while the host's row is open. Its session sorts five fixed questions by reading: who may act on such an object, which values the server sets, what its steps, its amounts and its one-use values let through. The questions that apply become one lead, whose row works them on objects it creates and registers itself. A host whose map names no type has no such step.

*In the code:* `state/environment.py` (`check_fact`, `recorded`, `types`, `brief_lines`), `coordinator/checklists.py` (`PER`).

## Dead ends

A dead end says that a route on a target leads nowhere, so that no later session tries it again. A brief lists those of its row.

Some are only claims at first. A *structural* dead end, which says that the route cannot work here at all, is a claim, and with `dead_end_claims: every` all of them are. A claim stands once another session, one that did not record it, has confirmed it. A fresh session that was shown a claim at its start and ended without confirming it makes the claim lapse: no later brief offers it for confirmation.

A dead end can depend on a condition, given in `unless`: this is closed unless we get an administrator's account. The planner can add a condition later. Beside its sentence each condition says what it waits for. A `right` is an access the run can use, on one host or wherever an account of a realm gets in. A `port` is an open port of the target, and `scope` a host that the scope does not hold. Everything else is a `judgement`, a credential that is only disclosed among them, which may say what it takes: the client's word, a deeper test, or a host that answers us again. An entry is as narrow as what it says, so a right that names no account may be any account's.

A condition that the run meets already is refused when it is recorded, with what the run holds. The names the ledger gives a host or a realm are read as one, and a right counts on a session's word and in doubt as well. Where the ledger holds no entry for a condition, it reads as a judgement of nobody's, and no document puts it to the client.

While the condition is not met, the facet the dead end names is *dormant*. The coordinator meets a right, a port and a scope by itself. The pass after the record that shows one asks the conditions this record can concern, and writes the meeting with the host and, for a right, the login that shows it. The record need not be a login or a port: a name that the map or the directory ties only now, a credential approved again or an exclusion taken back can show it too. A judgement is met by a worker on that host, the planner or the operator, who name what meets it: a finding, a lead, a map fact, or a credential by its reference. A credential that is denied, or a provided one that did not log in, meets none. They may meet the other kinds in the same way, because an entry can say the wrong thing.

Once a condition is met the route is open again, and a host's row that was closed before reopens for it, once, unless the operator had set it aside. The dead end stays met when what met it goes again: a session that finds the port closed or the account locked out records a new one.

A finding that proves the route after all refutes the dead end. Later briefs name it as refuted, so that the route reads as open.

*In the code:* `state/dead_ends.py` (`is_claim`, `conditional`, `conditions`, `holding`), `state/waits.py` (`met`, `due`, `refusal`), `coordinator/loop.py` (`MEETINGS`), `state/fold/dead_ends.py`, `state/fold/handlers.py` (`_lapse_claims`), `state/reactions.py`, `state/views/spawn.py`, [ADR-0076](../adr/0076-a-condition-of-a-dead-end-says-what-it-waits-for.md).

## The notes file

Each row has a notes file in the pod, for what a worker wants to tell the next one in its own words. The harness makes sure it is not forgotten. If a handler session ends and has not changed the file, the harness appends the notes and the summary of its hand-back, or the last words of a wrap-up turn that brought no hand-back. If there was nothing to append either, the next session's brief says that the file is behind.

*In the code:* `runtime/worker_run.py` (`_notes_state`, `_sync_notes`), `state/rows.py` (`notes_files`), `state/views/spawn.py`.

*Read next:* [`tracks.md`](tracks.md), [`reviews.md`](reviews.md).
