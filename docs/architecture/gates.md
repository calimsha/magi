# Gates and modes

A gate is a question that somebody must decide before one step is taken. A worker asks one before it changes something on a target, a guard asks one in place of a call it refuses, and the coordinator asks one before it spends more or ends the run. Each gate has a kind. The gate policy, a rule the coordinator applies to every open gate, says for that kind whether the gate waits for the operator, is approved and logged, or is denied. The mode of the engagement decides how much of this happens without the operator: `supervised` waits for him, `auto` works without him, and `ctf` approves the ordinary kinds on a disposable lab target.

A gate belongs to a row of the coverage or to the run itself, and then its row is called `coordinator`. Its row and the wording of its step name it, so no two open gates share both.

## Kinds and who raises them

| Kind | What it asks | Raised by |
|---|---|---|
| `noise` | a burst of requests to one host, a full collection of an Active Directory domain, logins past the limit on an account or that cannot be counted, or a command that floods a target | a handler; the noise guard; the login guard; the act guard |
| `state-change` | a change on the target, or a command that stops a machine or a service there | a handler; the act guard |
| `state-change-own` | a change on a fixture, an object the row registered before it created it | a handler's `state-change` request that names the fixture |
| `destructive` | something that cannot be undone, the removal of an artifact that is no fixture, a bulk delete, or a command that destroys a store or a tree whole | a handler; `record_cleanup`; the delete guard; the act guard |
| `active-interaction` | contact that a passive engagement avoids | a handler |
| `disclosure` | contact with a third party | a handler |
| `out-of-scope` | a step outside what was agreed | a handler |
| `scope` | that a destination outside the scope be reached | a handler; where the unknown-host policy is `gate`, the scope check, and the coordinator for a host of the client's that the pod's gateway refused |
| `new-host` | that a host join the scope | a handler; the coordinator, for a mapped address no row owns |
| `cred-use` | that a recorded credential be used, by any row | a handler; the credential guard, at a pending credential's first use |
| `capability` | that rows build fixtures with what an accepted finding proves | `record_fixture` |
| `account` | that a test account a worker created be used | the coordinator |
| `account-exclusive` | that a test account be one row's at a time | a handler |
| `access` | an access to the target that a session lacks, or the accounts the hosts with a login lack | a handler's blocked hand-back; the coordinator |
| `check` | that a request with a body, or a published check that sends one, go out | the scout of a host the operator picked |
| `pipeline` | that a check for default logins run on one seed | the harness, for its own run or a scout's |
| `promote` | that hosts of the inventory become targets | the planner |
| `checkpoint` | whether the work goes on as it does | a handler; the coordinator, after every 40 handler stages and fresh sessions |
| `budget` | more money, fresh starts or attempts | the coordinator |
| `operator` | anything only the operator can answer | a handler; the coordinator; the planner's session |

The ledger holds each role to its kinds. It refuses a handler the kinds `account`, `budget`, `pipeline`, `check`, `promote` and `access`, a scout every kind but `pipeline` and `check`, and any other worker all of them. The planner opens only its question and its `promote` gate, both on the run.

A worker asks with `gate_request`. The tool refuses `state-change-own` and `capability`, which come from naming a fixture and from `record_fixture`. It also refuses a request, a question to the operator and a `crack` request apart, whose host or step names a target the scope order holds back from the session's row ([`scope.md`](scope.md#held-targets)).

What a gate is about stands in its facts, never in the wording of its step. A worker's own step can name four **subjects**: a burst, a build of a public exploit by its CVE id, an endpoint and an object of the target. The ledger stores each in one form, and the guards, the search for an equal request and the gate policy compare those. A step that serves a finding rated high or critical can name it as `finding`, which matters in `auto` ([Unattended](#unattended)).

A request can name such subjects beside the fixtures its change is on, or beside the artifact it removes. The tool then opens two gates, one for the fixtures or the removal and one for the subjects, each with the worker's step and the name of what the other one asks about. Each is decided by its own rule, and the reply gives the answer of each. The kind of the request has to fit both: `state-change` for fixtures, `destructive` for a removal. Subjects beside a credential, whose kinds take none, or beside a crack's target are refused, and nothing opens.

### What a decision does

A decision either writes a record, or stands in the gate history, where a guard or a tool reads it.

| Decision on | What it does |
|---|---|
| `cred-use` | An approval lets every row use the credential on any host in scope. The operator's denial bars it for every row. |
| `account` | An approval puts the account in use, and a denial bars it, whoever decided. |
| `account-exclusive` | An approval marks the account exclusive, in `engagement.yaml` first where that file provides it. |
| `scope` | It becomes a standing rule and an entry of `engagement.yaml`, under `scope.in` or `scope.out`. |
| `new-host` | An approval brings the host into scope and places it ([Mapped hosts](#mapped-hosts)). |
| `promote` | An approval makes each host a target. One that is refused gets a journal entry, and the others are still placed. |
| `destructive` for a removal | It is recorded on the cleanup item, where the ledger looks when a worker reports the artifact removed. |
| `noise` naming a burst or logins, and any gate naming a build | It stands for that burst or build on the host of the row that asked. One about logins names accounts, a realm and per-account end times; its approval or denial covers just those pairs until those times. |
| `crack` | It stands for that hash or file on the row that asked. A list of `roe.crack_lists` needs no such decision. |
| `check` | It stands for that text on each host named, for every row. |
| `capability` | It stands for the finding on every row, and the finding is never asked about again. |
| `pipeline` | An approval covers one run. A denial is final for that pipeline and seed on every row. |
| a [one-use ask](#other-asks) | An approval lets the command run once, at the place the gate names. A denial bars its statements on that row for good. |
| `state-change`, `state-change-own` or `destructive`, of a worker's own step | An approval lets every change that the row's commands show at a target run until the stage ends, and a `destructive` one the deletions of single objects too. One that names a build lets what the build's files do run in every stage ([The act guard](worker-tools.md#the-act-guard)). |
| any other worker's step | The handler takes the step or leaves it. |

The gate policy's denial is weaker than the operator's in two rows of the table. On a `scope` gate it records no rule, and on a `cred-use` gate it leaves the credential undecided, so the next use asks again. Nobody answered, and a standing exclusion would be a decision nobody took.

*In the code:* `state/gate_table.py` (`TABLE`, `Row`), `state/models.py` (`GateKind`, `GateOpen`), `state/fold/gates.py` (`opens`, `_gate_open_shape`, `_gate_open_worker`, `_gate_open_admit`), `state/gate_ask.py` (`gate`, `SUBJECTS`, `subject_form`, `kinds`), `coordinator/gate_kinds.py` (`Kind`, `KINDS`, `kind_of`, `Effect`), `mcp/tools_ledger.py` (`LedgerTools.gate_request`), `mcp/noiseguard.py`, `mcp/credguard.py`, `mcp/deleteguard.py`, `mcp/actguard.py`, `mcp/bruteguard.py`, `mcp/tools_checks.py` (`ask`).

## Asks

An ask is a gate that puts a question to the operator. All `operator` and `budget` gates are asks, and each records which one it is. An `operator` gate that names none is a `question`.

An ask offers its answers as options, and the store writes them on the gate as it opens, so every surface shows the same ones. An option has an id, a label, what picking it does, and the status it records, `approved` or `denied`. `approve` and `deny` pick the one option of their status. Where several have it, as with the two approvals of the `standstill` ask, the operator names one with `answer`. Gates that ask about one step of a worker offer no options, and neither do a one-use ask or a pipeline's.

Two asks are the same when they are one kind of ask about one subject, or, where no subject is named, share the wording of their step. The same ask is put once: it opens nothing while the first is open, or after that was closed. An ask whose situation can come back, such as a stalled row, is put again when it does, but never beside its pending twin.

### Asks that hold a row

A row is held by one gate at a time, and the ledger refuses a second. While the gate is pending no stage and no scout of the row starts. The row stays open and keeps its session, its queued stage and its work in the pod, which only `/cancel` ends.

Every such ask has the same two options. `go on` releases the row, and `/reopen` picks it. `set aside` takes the row out of the run, and `/defer` picks it. A steer releases nothing.

| Ask | The row is held because | `go on` also |
|---|---|---|
| `hold` | the operator said `/hold` or `/cancel` | |
| `target-block` | its target blocked its scout | runs the scout again, told the answer |
| `attempt-ceiling` | its attempts reached the ceiling | grants 12 more |
| `spawn-budget` | it used 8 starts without progress | gives a fresh budget |
| `stall` | its last three own stages brought no progress | runs the queued stage with the operator's note and restarts the count |
| `fault` | its sessions cannot go on, for a cause the ask names | tries the stage again from the head of the model chain |
| `blocked` | every model family refused the work | ends the refusals the ledger holds and tries the stage again with the operator's note |

The first four hold the whole host, so a lead found on it gets no row meanwhile. The last three concern the row's own stage, and the host's leads go on. A row that is done can still be held by `target-block`, `fault` or `blocked`, because its scout or a last stage that settles its work can still fail. A move that takes a row out of work, such as a close, ends its hold.

No policy decides these asks, with one exception in `ctf` ([Gate policy](#gate-policy)). When each hold is raised is told in [`stages.md`](stages.md#holds-before-a-stage).

### Asks of a blocked hand-back

A handler that hands back because something stops it asks in the same write, by an `access` gate or by the ask `choice`, which has options of the handler's own. Neither holds the row. A hand-back that would ask for an access is refused where the policy denies the gate, or where the operator already answered it with `not provided` ([`stages.md`](stages.md#a-blocked-hand-back)).

### Asks of the run

These stand on `coordinator`. While one is pending no row gets a free handler slot; reviews, scouts, helpers and a consolidation go on. A `scope`, `new-host` or `promote` gate on `coordinator` holds the slots in the same way. A toolchain request, the author-family gate of a document, the planner's question, the question for accounts, `proposed-goals` and `decompose` are the exceptions: the hosts of a range that are targets already are worked while the rest waits for the answer.

| Ask | When it is put | The answers |
|---|---|---|
| `intake` | the reading of the brief left something out or recorded a rule in other words, a ban may forbid a scan of the harness, or the bans were not read | go on as things stand; stop the run |
| `goals` | no goal is in force and some wait for a confirmation | confirm them; stop the run |
| `proposed-goals` | the planner stated goals from what the run found, outside `ctf` | confirm them; turn them down, with a reason |
| `preflight` | a check at the start of the run failed | go on as things are; stop the run |
| `checkpoint` | the count of handler stages and fresh sessions is reached | carry on; stop the run |
| `cost-ceiling` | the spend reached `budgets.max_cost_usd` | raise the ceiling by the amount shown; stop the run |
| `decompose` | a range holds more than 256 mapped hosts | queue the rest; leave them |
| `inventory` | the recon is over and hosts wait for a promotion, or the recon left something open | close out; keep the run open |
| `standstill` | nothing can start and nothing is awaited | finish; go on; stop |

`intake`, `goals` and `preflight` are put before the coverage is seeded ([`run.md`](run.md#from-start-to-the-first-worker)). The operator's last decision on a set of failed checks holds at later starts. An approved set is asked about again only when an account that logged in fails anew.

An approved `cost-ceiling` sets the ceiling to the spend plus the amount offered and writes it to `engagement.yaml`. The amount is `budgets.cost_unit_usd`, else the ceiling it replaces; the first approval writes it there, so each later one grants the same. If that write fails, the decision is not recorded and each gate pass tries it again.

**`inventory`**, which the operator reads as "Recon complete", exists only where targets come from the inventory by promotion ([ADR-0038](../adr/0038-an-inventory-run-ends-at-the-operators-checkpoint.md)). It is put where the run would otherwise end or stand still. It shows the goals with the records that answer them, the hosts, what the recon left, and the leads worth a look. `close out` tests what was already promoted first, declares met each goal it showed with records, and runs `finish` when nothing is left to work and another goal is unmet. `keep open` leads to the same ask at the run's next end. The ask closes by itself when the operator picks a host or when what it shows no longer stands.

**`proposed-goals`** lists every such goal that waits, each with its record. No run waits for it, at its end neither, and an opening wakes no turn of the planner's. Once the goals that wait are others, because the planner proposed or withdrew one or the operator answered for one by a command, the ask closes and one on the rest is opened. A run that asks `goals` at its start asks for these too, so this ask closes then. Turned down, the goals are withdrawn for the operator's reason, and the planner reads the decision at its next turn.

**`standstill`** names the goals that are unmet and why each open row starts nothing. Its `go on` is refused until something changed that lets work start, for example a row reopened or a goal added. The ask closes by itself once that happened, or once the unmet goals are others.

### The question for accounts

Access control is tested between accounts, so a host with a login needs two accounts of each role. Once the listing of a web port shows a form with a password field, the coordinator counts the accounts in use on the host by the `role` their entries name, those with none as one group. A host lacks accounts when it has none, one alone in its group, or fewer than two of a role `roe.roles` lists.

The run asks for all such hosts at once, in one `access` gate on `coordinator` that lists each with its login and what it holds. A provided account the login check did not log in is named there. The card shows the first 20 hosts and counts the rest. A host found while the question is open joins it, which makes it a new opening: an answer given to the shorter list decides nothing. What each host holds is worked out again then, so a host that was given enough meanwhile stays in the list and says so. The hosts named go on as after a blocked hand-back, and none closes before the answer. When none of them is open any more, the question closes by itself.

After `provided`, each host whose accounts changed is steered to test with them, and an account named as not logged in is checked once more. A host still short is asked about again, together with every other one, when an account was given since the last question, when what it holds changed, or when a check of an account it names failed since. After `not provided` nothing asks again for the rest of the engagement: a host found later is recorded under that answer, and so is a host whose accounts change while it is worked. "Not tested" says of each host that was left short what it held at last, and nothing of one that came to hold enough.

### Other asks

`question` takes the operator's text as its answer, or `no answer`. The planner's session puts one question at a time this way. It holds nothing, its decision wakes no turn, and the next turn reads it. What a handler asks the planner with `ask_planner` is no gate.

`tool` asks that something be installed in the pod ([`roles.md`](roles.md#tool-requests)). The coordinator raises it too, for a toolchain that a repository's code needs.

`crack` asks to crack a hash offline. It says what the worker tried first, and only the operator decides it. For a crack that guesses from a word list his brief names he has decided already, and none is asked ([The brute-force guard](worker-tools.md#the-brute-force-guard)).

`family` asks whether a model of the author's own family may review a result when no other is left ([`reviews.md`](reviews.md#no-family-left)).

Four asks are **one-use**: a guard opened each for one command, and only the operator decides it. `bulk-delete`, on a `destructive` gate, is the delete guard's, for a command that deletes what it does not name one by one ([`worker-tools.md`](worker-tools.md#the-delete-guard)). The other three are the act guard's, on the target of an owner whose file lists them: `destroy` on a `destructive` gate, `stop` on a `state-change` gate and `flood` on a `noise` gate ([`worker-tools.md`](worker-tools.md#the-act-guard)).

`pipeline-run` is recorded by a `pipeline` gate and asks for one run on one seed ([The pipeline gate](#the-pipeline-gate)).

*In the code:* `state/gate_table.py` (`Row.options`, `Row.holds`, `Row.once`), `state/gate_ask.py` (`options`, `choice_options`, `asked`, `recurring`, `blocked_ask`), `state/gates.py` (`holds`, `hold_of`, `unanswered_asks`, `accounts_of`, `rows_of`, `session_question`), `coordinator/accounts.py` (`ask`, `given`, `reached`), `state/fold/gates.py` (`_holds`, `picked`, `_handed_back_asks`, `_done_ends`, `_picked_goes_on`, `_once_open`), `coordinator/gate_kinds.py` (`hold`, `ask`, `ask_goals`, `ask_preflight`, `ask_standstill`, `withdraw_run_asks`, `option_refusal`, `option_command`, `inventory_gate`, `toolchain_gate`), `coordinator/gates.py` (`checkpoint`, `open_cost_gate`, `inventory_checkpoint`), `coordinator/policy.py` (`coordinator_gate_pending`).

## Gate policy

The gate policy decides every pending gate at each gate pass: wait for the operator, approve and log, or deny. It starts with five rules about the single gate. The first that fits decides.

1. A gate of a kind that `roe.refused` names is denied ([Refused steps](#refused-steps)).
2. A one-use ask and a `pipeline` gate wait for the operator.
3. A `tool` request is approved where installs are `auto`, by `roe.installs` or by the target owner's file.
4. An `attempt-ceiling` is approved in `ctf` while a cost ceiling above 0 is set and the spend is under it. Without a cost ceiling it waits.
5. A gate that names something the operator denied before waits for him, whatever the mode.

Otherwise the kind decides.

| Kind | Ruling |
|---|---|
| `out-of-scope` | denied |
| `budget`, `operator`, `check` | waits |
| `access` | the target owner's entry, in every mode; a lab denies it |
| `account-exclusive` | approved in `ctf` and `auto`, waits in `supervised`; it can only narrow the run |
| `state-change-own` | approved where `roe.fixtures` is `own`, unless `state-change` is denied; else ruled as `state-change` |
| any other | the target owner's entry; without one it waits |

The last row depends on the mode. `ctf` approves these kinds, also where the owner's file denies them. `auto` turns a wait into a denial, with three exceptions: a `checkpoint` is approved, a kind named in `roe.auto_approve` is approved, and a gate on a high or critical path waits ([Unattended](#unattended)). An owner's file cannot have `destructive` steps approved: such an entry counts as a wait.

Some gates fall under several kinds. A `state-change` that sends a burst is also a `noise` gate. Each kind is ruled on its own, and the strictest ruling holds: a denial before a wait, a wait before an approval.

Three rules hold back an approval the kind would get:

- A `scope` or `new-host` gate for a host whose allow rule the operator removed is not approved. In `ctf` the same holds for a host the target did not lead to ([Self-scoping](#self-scoping)), and in the other modes for a `scope` gate whose host is not private or a lab name. The gate then waits, or is denied in `auto`.
- A `promote` gate waits until the operator approved the run's `inventory` ask, where targets come from the inventory.
- An OSINT engagement contacts nothing. Its `state-change`, `cred-use`, `account` and `destructive` gates are denied and its `active-interaction` gates wait at least, in every mode.

### Refused steps

A client may forbid a whole kind of step. `roe.refused` names such kinds, each with the sentence of the brief that says it, or with none where the operator set it: `noise`, `state-change`, `destructive`, `active-interaction`, `disclosure`, `cred-use` and `crack`. A step of a refused kind is never taken, whatever the mode, the owner's file, `roe.auto_approve` and `roe.fixtures` say. Each kind stands for itself, but for `state-change`, which covers the changes of the row's own fixtures and the run of an exploit's build too.

The setting is asked in two places. Where a worker's call is ruled, a guard, `gate_request`, `record_fixture` and `record_cleanup` ask it before they open a gate and before they look for an approval. So the call is refused with the sentence, no gate opens, and an approval given before does not help. A gate that is pending already, or that something else opened, is denied at the next pass, with the sentence as its outcome. The operator's own approval is refused with the same words until he takes the kind off the list.

The act guard refuses more than it asks about. Whoever owns the target, a command that deletes anything there is a `destructive` step, as one that destroys is, a command that creates or changes something there is a `state-change`, as one that stops something is, and one that floods is `noise`. A line typed into a session counts as at the target, but for a deletion or a change that is made in the pod, and so does a command that destroys in the pod outside `/workspace` and `/tmp`. What a code audit does at its own local instance does not ([`worker-tools.md`](worker-tools.md#the-act-guard)). What no tool's row tells, such as a `POST` with a body, is refused only where a worker asks for it (KL-5 of [`../security.md`](../security.md)).

Some things go on. A job that runs ends by itself. A session removes the fixtures of its own row one by one, which needs no gate: a command passes whose every deletion and change is spelled in the `removal` or the note of a fixture still owed, a URL on the fixture's own host by its path alone too. A credential the client provided, a test account of the run and a session either one opened are used as before, since `cred-use` is about credentials the run found. Pipelines have a list of their own, `roe.scan.never`.

A crack denied in this way counts as the operator's denial, and stays barred until he turns that decision round. The statements of a one-use ask are refused while the kind is on the list and no longer: once he takes it off, the same command asks him again.

### Objects that stay

Where the owner's file says `unremovable: operator`, as for a client and a program, a fixture that its author cannot remove carries a type, such as `order`. A request to change it names that type, and `roe.fixtures` alone no longer approves it. The operator's decision on a type stands on that host: an approved type is not asked about again, and a denied one refuses the request without a gate. The policy's decision covers its one request only.

### The pipeline gate

One gate opens for each pipeline, seed and row, where `roe.scan.default_credentials` is `gated`. It shows the endpoints whose default logins the run would try, the most logins one endpoint gets, and the most that use one account name at one service. The two numbers are the ones counted from the templates for these endpoints, not the owner's bound (`account_logins`, 2 on a client's and a program's target, none on a lab's and the operator's own). An approval covers one run on exactly that set at those numbers. When either has changed by the time the run starts, nothing runs and the gate opens again on the new one. The run counts anew from the templates it copies and leaves out one that would pass either number, or for which the limit on logins leaves a host no room. It spends the approval after its job has started, in the write that records the endpoints as tried, so a start that fails spends nothing and leaves nothing tried.

No session is told of a gate for the harness's own run. Approved, the harness starts the run, and denied, it records the run as refused. The question holds nothing but that run: the seed's row closes beside it, set aside for that step alone, and its hosts may be promoted. The answer is taken up whether the harness closed the row by then or not, until the goals are met or the run finishes, and the row is then covered. On a row the operator set aside or closed himself nothing starts until he reopens it.

*In the code:* `coordinator/policy.py` (`open_gate_policy`, `critical_path`), `state/modes.py` (`gate_policy`, `unanswered`, `strictest`, `Refusable`, `refusal`, `NO_CONTACT`, `AUTO_APPROVABLE`, `withdrawn`), `state/gate_ask.py` (`kinds`, `refused`, `denial_stands`, `STAYS`), `mcp/worker.py` (`WorkerContext.refused`), `commands/ops.py` (`_not_refused`), `coordinator/gates.py` (`judging`, `operator_waits`), `engagement/profile.py` (`OwnerProfile`, `gate_policy_in_force`), `exec/scope.py` (`auto_scopable`), `mcp/tools_pipelines.py` (`PipelineTools._gate`, `_spend`), `state/gates.py` (`pipeline_gate`, `covers`), `content/owners/`.

## Modes

A mode is a set of facts that the gate policy, the scope check and the loop read, so that a rule asks for a fact and seldom for a mode's name.

| Mode | Approves gates | Self-scoping | Unattended |
|---|---|---|---|
| `supervised` | no | no | no |
| `auto` | no | no | yes |
| `ctf` | yes | yes | no |

Only the `lab` target owner allows `ctf`. A finding is sent back once in `ctf` and twice in the other modes. In `supervised` the planner's larger directives become cards that the operator approves ([`ledger.md`](ledger.md#who-records-what)).

Whether a run waits at a gate is a separate choice. `supervised` and `ctf` wait for the operator, unless the run was started with `--no-wait`.

### Self-scoping

In `ctf` a host joins the scope without a question when the target led to it. That is a private address which a record of a host in scope names, and a lab name whose addresses are in scope, are led to in the same way, or are not known yet.

Three things are never taken in: a range, the pod's own address, and a neighbour of a declared host or of the pod. A neighbour is an address in the network over which the pod reaches the declared host, such as another machine of the same VPN lab. Where that network is wider than a /16, or the pod knows no route, the host's own /16 counts.

A call's hosts are recorded as its check passes, before anything runs, and the coordinator's next pass writes their rules. So a command that fails afterwards leaves its hosts recorded all the same, and a check that refuses records none. Behind a gateway that enforces, the call then waits up to ten seconds until the gateway has taken the hosts, and is refused with the advice to repeat it when it has not.

One reading answers for a call that reaches an undeclared host, for a worker's `scope` or `new-host` gate and for a mapped address. The gate records why the host is taken in or why not. The policy approves by that, and the operator sees it on the card. A request the worker can settle itself, for an address no record names yet, is refused with what to do first.

### Unattended

In `auto` nobody answers, so the policy denies what would wait. A handler that is denied goes on with other work or hands back.

Two settings answer in advance. `roe.auto_approve` names kinds the operator approves for the run: `noise`, `state-change`, `cred-use`, `capability`, `new-host`, `scope`, `account` and `promote`. It never lifts a denial in the owner's file. `roe.fixtures` covers changes on the row's own fixtures. Both are read again at each pass.

A gate is on a **high or critical path** when its `finding` fact names a lead or a finding of its own row that the ledger rates high or critical at that moment. Such a gate waits for the operator where it would be denied only because nobody answers ([ADR-0039](../adr/0039-a-gated-step-on-a-high-or-critical-path-waits-for-the-operator.md)).

Some gates therefore still wait, and a run that does not wait for the operator pauses at them. It works on past those that concern one row or one step: a held row, a blocked hand-back's ask, the question for accounts, a worker's question, a one-use ask, a check, a pipeline, a high or critical path and the planner's question. It ends `paused` at them only when nothing else can run. At any other gate the policy leaves to the operator, for example the cost ceiling, a tool request or a review without a reviewer, it pauses at the next gate pass. A run with `--no-wait` in another mode does the same. How runs end is told in [`run.md`](run.md#how-a-run-ends).

*In the code:* `state/modes.py` (`MODES`, `ModeFacts`, `unknown_hosts_default`), `exec/takein.py` (`read`), `mcp/worker.py` (`WorkerContext.host_facts`, `record_counted`), `coordinator/gates.py` (`awaited_of`, `_stops_for`, `paused_idle`), `coordinator/gate_kinds.py` (`row_question`), `state/findings.py` (`on_path`).

## The life of a gate

### Opening

Opening a gate that is still pending asks it again with what the new opening names. A repeated `operator` ask changes nothing. A gate that is decided but not yet closed takes no opening, so a decision cannot be lost by asking again. A one-use ask and a pipeline gate are the exceptions: they can be asked again once their one approval is spent, and a pipeline gate also on another set of endpoints.

The ledger also refuses a worker's gate about a burst, build, object type, crack, check or credential that already stands denied. Only the operator can lift that.

### Deciding

The coordinator runs a gate pass in every tick. It withdraws asks of the run whose question is settled and approves credentials that need no gate, such as a token derived from an approved credential. It opens the `account` gate for each new test account, unless the credential the account came from is denied. If the account was registered as a fixture, the decision on that fixture is the account's too: a denial carries to every account recorded as it, and an approval to the first. Then the gate policy judges each pending gate, the run's own first.

The operator decides with `approve`, `deny` or `answer`, or by approving a card the planner proposed. His decision is bound to the opening he saw. If the gate was decided, closed or asked again since, the decision lapses and changes nothing. In the same way a pass never overwrites a decision the operator recorded while it was judging.

A decision and what it does in the ledger are one write. An effect outside the ledger comes first: a tool is installed, or `engagement.yaml` is written, before the decision is recorded. The gate closes in that write unless a session has to be told.

### Telling the session

A decision reaches a session in one of three ways:

- A handler's call that opens a gate waits for the answer, up to 10 seconds. A few guards refuse at once instead ([`worker-tools.md`](worker-tools.md#the-gates-answer)).
- A decision that comes later in the same turn arrives with the next tool result.
- Otherwise the session has ended its turn and is parked. The decision makes the row due, and the first prompt of the session that starts there tells it. That is the stored session or, when it cannot be resumed, a fresh one; if another stage is saved for the row by then, that stage runs and reads it.

The session's read of the decision is an event, `session.read`, and it closes the gate in the same write. A start that fails, a crash or a stop in between loses no decision: the gate stays decided. It also closes when its stage or its row ends ([How long a decision stands](#how-long-a-decision-stands)). A row parked on several gates waits for all of them, but goes on without the rest once its oldest decision has waited 30 seconds.

While the run is held no decision is told: after a stop was read, under the operator's finish, outside the testing window, or with the spend at its ceiling.

### When the run is ending

Once the goals are met, a decided gate starts a row only for work the run still does, such as a revise stage or a cleanup. The run waits for no other gate of a row. Under the operator's finish it waits for the `inventory` ask alone. The run never closes out while the policy still has a gate to decide, while a recorded decision of the operator is not yet applied, or while a row still has to read one, unless a runner stays down.

![A question: who asks it, who answers it in each mode, and what follows](../images/gate.svg)

*In the code:* `coordinator/gates.py` (`process_gates`, `_decide_by_policy`, `_decide_accounts`, `_approve_creds`, `answer`, `for_phase`, `unsettled`, `end_hold`), `coordinator/gate_kinds.py` (`decision`, `Decision`, `asking`), `state/fold/gates.py` (`_undecided`, `_subjects_not_denied`, `_gate_use_left`, `_handed_back_lapses`, `_begun_lapses`, `_closed_ends`, `_used_ends`), `coordinator/inbox.py` (`SessionInbox.decision`, `SessionInbox.brief`), `state/holds.py` (`withholds`), `coordinator/stages.py` (`due`, `goes_past`), `state/gate_ask.py` (`stands`, `turnable`, `overruling`), `commands/ops.py` (`pick_gate`).

## Reading a gate

`state/gates.py` is the one reader. The snapshot holds the gates that are not closed, and `gates.of` finds them by row, step, kind or status. Closed gates are found only in the gate history, a projection that every gate event updates ([`ledger.md`](ledger.md#projections)). It answers what stands of a burst, whether an approval is left to use, and which openings are pending.

A reader that tells a decision asks `gates.standing` first. It says at the ledger's present head whether the gate is pending, stands, was used, is resolved, lapsed or is denied. The words for each standing come from one table, by who reads them: the operator, a session, the planner or the notes. The planner's have no place for a text a worker wrote. `gates.terms` says what an approval covers and when it ends, as the table below does.

Whose decision it was is read from the record. It is the policy's when the coordinator recorded it without a note, on a worker's gate, a tool request or an attempt ceiling, and the operator's otherwise.

A fresh session on a row is told the newest six steps its gates denied, each with the operator's note, unless the denial was lifted.

### How long a decision stands

| Approval | It covers | It ends |
|---|---|---|
| a worker's own change or deletion: `state-change`, `state-change-own`, `destructive` | the step, as often as the stage needs it | with the stage that asked |
| another step of a worker's own: `active-interaction`, `disclosure`, a worker's `checkpoint` | one use | with the stage that asked |
| a burst, a build, a type of object that stays, a crack, a check | every use of what it names | with a later denial of the same thing, the operator's or, where the policy approved it, the policy's |
| the removal of an artifact | one removal | when the item is resolved |
| a one-use ask | one run of the command | when it was used |
| a pipeline | one run | when it was used or its gate opens again |
| any other | what its record says | when the record changes |

A gate that names a burst and an endpoint keeps both terms: the burst stands, and the endpoint's part ends with the stage.

A stage ends with its hand-back, with the start of another stage of the row, or with the row's close. The gates of the first two lines close in that write, pending or decided, with the reason `lapsed`. Parking a session ends no stage. If no session was told a decision before its gate lapsed, the row's next session is told it as it then stands, but the row does not start for it. A row's close ends all its gates in the same way, except a review's `family` gate and the harness's own `pipeline` gate, which ask about no session's work.

The operator's last word wins over his earlier one and over the policy's. `deny --opening` with the number of an approved opening ends that approval, and `approve --opening` lifts a denial. This works for a burst, a build, an object type, a crack, a check, a credential and a test account. The change is recorded as a new gate, opened, decided and closed in one write, and the old one stays as it was. A session that already read the old decision is not told, so the operator steers it.

*In the code:* `state/gates.py` (`identity`, `of`, `pending`, `holding`, `History`, `standing`, `terms`, `WORDS`, `by_policy`, `History.denial_brief`), `state/gate_ask.py` (`telling`, `shown`).

## Mapped hosts

Under `admission: map`, the hosts a worker records on the map can become targets of their own. Each pass looks at the addresses in scope that no row owns. In `ctf` a private one gets a row at once, and any other gets a journal entry only. In the other modes the coordinator opens one `new-host` gate per address, once in the engagement. A pass makes at most 8 rows and gates, and the rest follow in later passes.

Some addresses are never placed this way: the pod's own, the gateways of its routes, and special addresses such as loopback.

An address inside a range that has a row asks no gate: under `map` it becomes a row below the narrowest such range in the next pass, for the range was admitted whole. It becomes none where the operator set that range aside.

Which addresses are one host is what the sessions recorded in the field `addresses` of its record, and no text of a fact is read for it. An address that several hosts list is held by the first that listed it. A host that another one holds passes its own on to that one, and a record that would turn such a relation round leaves the address out.

Such an address becomes no target by itself and asks no gate once the host that holds it has a row, or gets one by itself. The journal says once in a run whose address it is, on whose record, and that `magi scope promote` makes it a target. Where that host can have no row, because it is out of scope, login-only or in a range that was set aside, the address is placed like any other. Two hosts that both have a row when a record joins them both keep it.

A name on an address that a row owns is a virtual host of that row. It joins the scope and the row's handler is told, but it gets no row. A name with no known address joins the scope without a row until the map gives it one. An approved `new-host` gate follows the same rules, and the reporter's session is told whose address it named. The operator's choice of `target` makes the host a row in any case; the gate policy's approval does not. A range approved at one becomes a row that a scout maps first, as a range of `scope.in` does.

Under `admission: inventory` the map makes no target. The coordinator only attaches names to the rows that own their address, and the host of a worker's approved `new-host` gate joins the scope and the inventory. A row then comes from a promotion alone ([`scope.md`](scope.md#admission-and-promotion)).

*In the code:* `coordinator/targets.py` (`place`, `place_mapped`, `_Pass.held`, `place_new_host`, `map_offer_left`, `promote_approved`, `decompose_rest`), `coordinator/gate_kinds.py` (`new_host_gate`, `_decide_new_host`), `state/placement.py` (`holder`, `addresses`).

*Read next:* [`scope.md`](scope.md), [`worker-tools.md`](worker-tools.md), [`stages.md`](stages.md), [`reviews.md`](reviews.md).
