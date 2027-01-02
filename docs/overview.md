# MAGI overview

## What MAGI is

MAGI runs AI model sessions against the targets of one security assessment and keeps them inside what the operator
declared. The **operator** is the person who runs the assessment. The operator writes the scope and a brief. MAGI plans
the work, runs the sessions, checks the destinations they name against the scope, asks for a decision before a risky
step, and records what was done.

One assessment is an **engagement**: a directory with its settings, its scope, its record and its documents. Five parts
work on it:

- The **coordinator** drives the run. It is code, not a model. One coordinator at a time works an engagement, and a
  second start fails.
- The **workers** are the model sessions. Each one plays a role, such as handler or reviewer.
- The **runner** is the container the model sessions run in. It holds the model client, pi, and no testing tools.
- The **pod** is the engagement's own Exegol container. The workers' commands are executed there, but for those that open
  or run what was taken from a target: these run beside it, in a container without a network.
- **magi-web** is the browser interface. The operator can work with the `magi` command line instead.

A small service on the host, the **host agent**, does what the containers cannot do themselves: it creates pods,
rebuilds the stack and installs tools.

![The parts of MAGI: the operator, the coordinator with the ledger, the runner with the model sessions, the pod and the targets](images/parts.svg)

Three rules carry the design:

1. **Code decides what runs.** The coordinator starts every worker of a run and picks its model. A handler can ask for
   a helper, and the coordinator decides whether it starts. It applies the budgets and the stops. One model, the
   planner, reads the run as a whole and may steer it, but only through records the coordinator admits. No model
   decides a gate.
2. **The ledger is the truth.** Every change is recorded in the engagement's **ledger**. What must survive a crash
   lives there, never in a session's memory.
3. **Workers act only through MAGI's tools.** They have no shell of their own. Each tool call is checked before the pod
   acts on it.

*In the code:* [`architecture/packages.md`](architecture/packages.md),
[`architecture/host-agent.md`](architecture/host-agent.md); `coordinator/loop.py` (`Coordinator`), `mcp/hub.py`
(`WorkerHub`), `commands/runs.py` (`RunManager`), `agent.py`.

## A run, start to finish

A run takes an engagement from its scope to its documents. It can be stopped and started again at any point: the next
run continues from the ledger.

![A run in three parts: before the work on the targets, pass after pass, the end; then the other ways it can end](images/run.svg)

### Starting a run

The operator starts a run in magi-web or with `magi run`. A run does not start when the engagement's file is invalid,
or when the handler, the reviewer or the reporter has no model.

**The brief.** `brief.md` is the operator's text about the engagement. When it is new or has changed, the planner reads
it once. The coordinator lifts what the brief writes out, such as credentials, scope and the client's limits, into the
engagement's files, and holds each value against the text. Conduct and hints become standing orders, and how findings are
rated and what the report has to be go to the reviewer and the reporter; the planner alone reads the brief whole. A value
or a rule that the brief does not write out is put to the operator at one gate. So are the **goals**, the results that end
the run, in every mode but `ctf`. No scout or handler starts before these answers.

**The preflight.** The pod then checks its way to the targets: the route it takes, the address its traffic leaves from
and, where the operator asked for it, whether the provided accounts log in. A failed check is put to the operator at
one gate. An OSINT engagement contacts nothing and has no preflight.

**The seed.** The first run turns the scope into the **coverage**, the run's worklist. Each entry that names a target
gets a **row**. Where hosts are promoted from an inventory ([below](#scope-and-admission)), the hosts the scope names
share one row.

From then on the coordinator works in passes. Each pass reads the ledger, settles what ended and starts what may start.

### A host and its leads

A host has one row, however many services it runs. What the row has to settle are its **steps**. They come from
checklists, and each one says what closes it.

![A host from the scope to covered: the first look, stage by stage, and what a hand-back brings](images/host.svg)

The harness takes the first look itself, before any model session. It runs **pipelines**, fixed series of commands: a
port scan, then for each web port a listing of its inputs, a probe of those inputs as far as the scan policy allows,
and a search for further virtual hosts, which goes on beside the sessions. What the others found is on the ledger when
the first session starts. A pipeline that failed, or that found a name somebody must judge, leaves its step to a session.

The first session on a host is its **handler**, the worker that owns the row. Ranges, wildcard domains and repositories
get a **scout** first, which maps them. Where the map makes the targets, each host found in a range gets a row of its own;
where an inventory holds them, it is not ([below](#what-becomes-a-target)). A repository is usually split into **audit
surfaces**, each one class of weakness or one business module.

A **lead** is a claim nobody has proved yet. A lead recorded on a host is worked on a row of its own beside the host's,
named like `10.0.0.5#f-012`. Up to six rows of one host are worked at once, and eight handlers in the whole run, unless
the operator sets other numbers.

Which row goes next is ranked in code, by what the row would do next. By default a host's recon comes before another
host's lead. A flag hunt and a red team take the lead first. The planner can reorder rows of equal rank.

### Stages and progress

A handler works its row in **stages**. A stage has one objective and a condition that ends it. A fresh session knows
its system prompt and its first message, which holds the rules of engagement, the standing orders, the objective,
the skill it needs and what the ledger knows about the row. A session that is still well short of its limit is resumed
for the row's next stage, if the stage runs on the same model. Otherwise a fresh one starts from the ledger.

A stage ends with a **hand-back**, the handler's closing report. It says what was done, which finding drafts are ready
for review and what the next stage should be. It may also name what blocks the work, such as an access only the
operator can give.

Progress is counted in evidence, not in words: a new port, fact, credential, right, finding or achieved step. Three
limits hold a row at a gate:

- 12 attempts that count; a failed one does;
- 8 sessions ended without progress;
- 3 stages in a row without progress.

### When work waits or stops

**At a gate.** A **gate** is a question that work waits on ([Gates](#gates)). The handler's call waits ten seconds for
the answer. After that the session is parked: it ends its turn and uses no process. The coordinator resumes it with the
decision. Other rows go on.

**At a full context.** Each session has a **context line**, set well below the model's limit. A session that reaches it
gets one last short turn to hand back. A fresh session continues the stage from the ledger.

**When a model fails.** Each role has a chain of models. If one fails, the work moves to the next, and the ledger
records it. If a model refuses, its whole model family is passed over for that target. A rate limit, an unpaid bill or
an outage pauses the provider for a while, in every run.

**When the operator says so.** `stop` asks the running sessions to hand back and cancels those still running after five
minutes. `stop --now` cancels them at once. The next run continues the work.

### Reviews

A handler writes a finding as a draft. A **reviewer** judges it, in a session of its own and on a model of another
family than the author's. The operator can turn that rule off. The reviewer reads the cited evidence itself and gives
one of three verdicts:

![From a lead to the report: written up, its proof looked up, reviewed, a second opinion, the operator's word](images/finding.svg)

- `accept`: the draft is copied to the engagement directory, at the severity the reviewer gives it.
- `revise`: the handler corrects it. Two rounds at most, one in `ctf`; then the reviewer must accept or reject.
- `reject`: the draft goes no further.

When no other model family is available, a gate asks the operator whether a reviewer of the author's family may do it.
A draft on which no review reached a verdict reads UNREVIEWED and never counts as accepted.

A finding accepted as high or critical owes a second opinion, the **confirmation**, from a reviewer of neither the
author's family nor the first reviewer's. The confirmer can lower the rating or send the draft back. It cannot raise
the rating. If there is no such reviewer the finding stays accepted and is marked `unconfirmed`.

The operator has the last word on an accepted finding, during a run or after it. He can give it another severity, which
no later review of the same text changes, or send it back to be worked and judged again.

A finding is one root cause on one host. Thirty pages behind one missing check are one finding with thirty places. A
lead becomes a finding only when a session reproduces it and the harness has checked the proof. Until then no document
counts it.

### Close-out

Close-out writes the documents. There is always an `analysis.md`; the other documents depend on [the kind of
work](#kinds-of-work-target-owners-and-modes). Some are written by a **reporter** session. Others are **views**, which
the harness renders from the ledger, with the reporter adding prose only.

Each document is reviewed on its own, except the inventory and the internal ledger document, which are pure renderings.
A document whose review reached no verdict is delivered under a banner that says `UNREVIEWED DRAFT`. If the record
changed after an accepted review, a banner says that too. A document for the client is not delivered while it holds an
internal name, such as a ledger id.

`debrief.md` closes the engagement. It states the outcome, lists what was **not tested**, and gives the run's figures:
the sessions, the tokens and cost, the refused calls and how long the gates waited.

### How a run ends

A run works until its goals are met. Then it settles: it starts no new testing and finishes what it owes, such as
revisions and, on a client's or a program's target, the removal of what it created there. Then it closes out.

If nothing can start and a goal is still unmet, the run is at a **standstill**. It asks the operator, who can finish
the engagement as it stands, go on after changing something, or stop. The operator can also use `finish` at any time:
no new work starts, the sessions hand back, and close-out follows whatever the goals say.

| A run ends | When |
|---|---|
| `done` | close-out has run, because the goals were met or the operator finished the engagement |
| `paused` | only the operator can move it on: an open gate in an unattended run, a standstill, or a runner that stays down longer than ten minutes |
| `stopped` | the operator stopped it or refused something it needs, or work was left that it could not start |
| `interrupted` | it failed on an error or was killed |

*In the code:* [`architecture/run.md`](architecture/run.md), [`architecture/stages.md`](architecture/stages.md),
[`architecture/sessions.md`](architecture/sessions.md), [`architecture/reviews.md`](architecture/reviews.md),
[`architecture/tracks.md`](architecture/tracks.md); `coordinator/loop.py` (`Coordinator.run`, `tick`, `drain`),
`coordinator/startup.py`, `coordinator/preflight.py`, `coordinator/seeding.py`, `coordinator/driver.py`,
`coordinator/stages.py`, `state/allocation.py` (`rank`), `state/progress.py`, `coordinator/reviews.py`,
`coordinator/closeout.py`, `state/goals.py` (`phase`), `state/not_tested.py`.

## The roles

A role decides which tools a session gets. A tool that a role does not have does not exist for its session. The
**planner** directs the run, the **handler** tests a row, and the **scout** maps what is there. A handler can be helped by
a **generator**, which builds one artifact such as a payload, a **screen** session, which works a remote desktop, and a
**cve** session, which looks up a product's known vulnerabilities. The **reviewer** judges what they found, and the
**reporter** writes the documents. [`architecture/roles.md`](architecture/roles.md#what-each-role-is-served) tells who
starts each and what it may record.

The operator gives each role a **binding**, a named model on the runner, and a chain of bindings to fall back to. A
handler, a reviewer and a reporter are required. Without a planner the run still works, with stages that come from the
hand-backs and the operator.

A handler that misses a tool asks for it. The question is put to the operator, unless the engagement is set to approve
installs. The host agent installs the tool, never a worker.

*In the code:* [`architecture/roles.md`](architecture/roles.md),
[`architecture/worker-tools.md`](architecture/worker-tools.md), [`models.md`](models.md); `mcp/registry.py` (`TOOLS`,
`served`), `config/schema.py` (`ROLES`), `coordinator/helpers.py`, `coordinator/installs.py`, `content/roles/`.

## The ledger

The ledger is one file, `magi.db`, in the engagement directory. It holds a log of events that is only ever added to,
and a **snapshot**, the current state computed from that log. `magi state verify` replays the log and compares the
result with the snapshot, so a state that was changed behind the log's back shows.

![How a change is recorded: one way in, its checks, then event and state stored in one step](images/ledger.svg)

Every change goes through one write path. Each kind of event names who may record it, and the ledger refuses it from
anyone else: a worker cannot record an operator's decision. Workers record through typed tools only, never by writing
to the file.

The scope and the settings are written in `engagement.yaml`, which the operator can edit. The ledger records the values
in force.

*In the code:* [`architecture/ledger.md`](architecture/ledger.md); `state/store.py` (`EventStore`), `state/db.py`,
`state/fold/registry.py` (`check_actor`), `engagement/loader.py`.

## The planner

The planner is the model that sees the whole run, and the one the operator talks to. It has one long session per
engagement, resumed turn by turn. A turn starts when something happened that may change the plan, such as a hand-back,
a new row or an accepted finding, or when the operator writes to it. It reads the ledger with read-only tools and
answers with **directives**, typed records that the coordinator checks and applies.

![What wakes the planner, its one turn, and what it may and may never do](images/planner.svg)

By default the planner can order the waiting rows, write a row's next stage, record a lead, rule on open steps, state a
goal or declare one met, set itself a standing order, guide a row's sessions, ask the operator a question, and
interrupt a session or have it hand back. It cannot start a session, run a command, decide a gate or widen the scope.
It can ask for hosts to become targets only where the operator enabled that, and a gate decides it. In `supervised`
mode the heavier directives, such as replacing a stage or interrupting a session, become cards that the operator
approves first.

`coordinator.planner_session` sets how far this goes, and `coordinator.planner_directs` which directives take effect
([the planner's session](operating.md#the-planners-session)). A planner that fails does not end the run.

The operator talks to the planner in magi-web's Planner tab. The planner can propose a command there. It runs only when
the operator approves the card.

A **standing order** is a lasting restriction, for the whole engagement or for some rows. The operator records one with
`/order`, and the harness one for a sentence of the brief on conduct or on a host. It binds the planner and the workers.
Only the operator can lift it, but for one of the brief, which ends when the brief no longer says it.

*In the code:* [`architecture/operator.md`](architecture/operator.md),
[`architecture/sessions.md`](architecture/sessions.md#the-planners-session); `coordinator/turns.py`,
`coordinator/planner.py`, `coordinator/directives.py`, `state/wakes.py`, `state/standing.py`, `mcp/tools_planner.py`,
`commands/cards.py`.

## Steers and skills

A **steer** is guidance for a row's sessions, from the operator, the planner or the harness. A running session reads it
with its next tool result; a session that starts later reads it in its first message. `steer!` interrupts the running
turn instead. The operator's steers outrank the planner's. No steer releases a hold or approves a gate.

The testing method lives in **skills**: a text per subject under `content/skills/`, each with reference pages. A stage
names the skill it is worked from, and the session's first message carries it. Where nobody named one, a stage on a live
target opens on the pages of the services the map holds there, and the pages of its kind of work follow. Workers can search
and open the others. The harness also attaches a page by itself, once, when the ledger shows it is needed, for instance the
Active Directory method once a domain controller is found.

Some skills have a **checklist**, the steps a row must settle. When a fact on the ledger makes a step apply, such as a
web port or a new account, the coordinator opens it on the row. The row is not covered while such a step is open. This
makes "was that tried?" a question the ledger can answer.

*In the code:* [`architecture/worker-tools.md`](architecture/worker-tools.md#skills),
[`architecture/sessions.md`](architecture/sessions.md#steers),
[`architecture/stages.md`](architecture/stages.md#steps); `state/steers.py`, `skills/service.py`,
`skills/checklists.py`, `coordinator/checklists.py`, `state/triggers.py`.

## Scope and admission

The scope is a list of typed entries in `engagement.yaml`, `scope.in` and `scope.out`: hosts, networks, domains, web
addresses, repositories. The operator's later decisions add to it: a decided `scope` gate becomes a standing rule and an
entry in the file.

### The scope check

Before a worker's call runs, the **scope check** reads the destinations it names. It reads the command line, the
scripts and files the command runs, the lines typed into an open session and the address of a remote desktop. It
decides each destination.

![What a call passes before it reaches a target: the check of what it names, the pod or the side container, the gateway](images/scope-check.svg)

What the operator excluded is refused, even if something else would allow it. A target that the scope's order holds back
is refused to the sessions that could reach it from another row. What the scope holds passes, and so do the hosts of
tooling and those that workers may only log in to. Everything else is undeclared, and the **unknown-host policy** decides:
it is refused, put to the operator at a `scope` gate, or, in `ctf` mode, added when the target itself led there.
[`architecture/scope.md`](architecture/scope.md) has the kinds of entries, the order of the decision and each policy.

**The scope check is not a firewall.** It reads what a command names. It does not see a destination that is encoded or
computed while the program runs. A gateway with `pod.gateway: enforce`, which a new engagement on a client's or a
program's remote target starts with, has the pod's network refuse such a destination; `record` notes it and lets it
through, and with no gateway nothing filters the network. The check stops a model's mistake, not an adversary.

Two cases differ. A cve session may also reach a set list of vendor advisory sites. An OSINT engagement has no scope
check: contact with the subject waits at a gate instead.

### What becomes a target

Being in scope and being a target are different things. The engagement's **admission** says what makes a host a target:

- `map`: each entry that names a host is a target, and so is every host recorded in a range, up to 256 per
  range before a gate asks. A host that turns up elsewhere in scope waits at a `new-host` gate. In `ctf` a private one
  becomes a target at once.
- `inventory`: scouts and pipelines list the hosts first, in an **inventory** apart from the coverage. A host becomes a
  target only when it is **promoted**. The operator promotes; the planner can only ask.

By default an external surface works by its inventory and a flag hunt by the map. The other kinds that test hosts take
the inventory when the scope holds a range or a wildcard, and the map when it does not. `ctf` mode always works by the
map.

Under `inventory` the run does not close out on its recon alone. While hosts still await a promotion, it stops at a
checkpoint that only the operator can answer. The operator either promotes hosts to be tested or lets the run close
with the rest untested.

`roe.depth: recon` goes further: the run only looks. No handler starts and nothing is promoted. It is the default for
an external surface that belongs to a client or a program.

*In the code:* [`architecture/scope.md`](architecture/scope.md),
[`architecture/gates.md`](architecture/gates.md#mapped-hosts), [ADR-0004](adr/0004-scope-is-an-argument-check.md),
[ADR-0031](adr/0031-an-inventory-is-held-apart-from-coverage.md); `exec/scope.py` (`ScopeCheck`), `exec/extract/`,
`exec/takein.py`, `engagement/models.py` (`Scope`), `engagement/profile.py` (admission), `coordinator/targets.py`,
`state/inventory.py`.

## Gates

A gate is a question that work waits on until it is decided. A handler asks for one with a tool. Some are raised by a
guard, code that recognises a risky command and refuses it until the gate is decided. The coordinator raises the rest.

![A question: who asks it, who answers it in each mode, and what follows](images/gate.svg)

Each gate has a kind, such as `noise` for a burst of requests, `state-change` for a write to the target, `cred-use` for a
credential that was found, or `scope` for a destination outside it. What happens to it depends on two things: the target
owner's **gate policy** and the [mode](#kinds-of-work-target-owners-and-modes), which says who answers. Some questions
wait for the operator in every mode, such as a bulk delete. [`architecture/gates.md`](architecture/gates.md) has every
kind, who raises it and how it is decided.

An unattended run keeps one more kind of question for the operator. If a handler says that the step serves a lead or
finding rated high or critical, the gate waits instead of being denied. The other rows go on, and the run pauses when
nothing else is left.

An approval covers what the gate names and nothing more, but for that of a change or a deletion, which covers the
handler's steps of that kind until its stage ends, unless it names one item to remove. On a client's and a program's target a command that shows such a step
is refused without one.

**Objects the run creates.** A worker that needs an object on the target, such as a test account, registers it first as
a **fixture**. From then on the run owes its removal. With `roe.fixtures: own`, changes to such objects are approved
without a question each time. On a client's or a program's target this does not cover creating something the worker
cannot remove again: that is decided like any other state change. A state that others use, such as a service or a
setting, is registered before a worker changes it too, and the target's other sessions are told of either.

*In the code:* [`architecture/gates.md`](architecture/gates.md),
[`architecture/worker-tools.md`](architecture/worker-tools.md#the-gates-answer),
[ADR-0039](adr/0039-a-gated-step-on-a-high-or-critical-path-waits-for-the-operator.md); `state/models.py` (`GateKind`),
`state/modes.py` (`gate_policy`), `coordinator/policy.py` (`open_gate_policy`), `coordinator/gate_kinds.py`,
`state/fixtures.py`, `mcp/actguard.py`, `mcp/deleteguard.py`, `mcp/noiseguard.py`, `mcp/credguard.py`.

## What keeps it safe

The guarantees are checks in code on every call, not instructions a model is asked to follow.
[`security.md`](security.md) states each one with its limits: what a session can do, where secrets go, what a proof
shows, and who reaches the web interface and Docker. What a session sees, a secret included, goes to the model's provider
and stays in the transcripts.

![Seven layers between a model and the outside, each with what it holds and what it does not](images/safety.svg)

The operator can open the pod's terminal and desktop from magi-web. That is **manual control**: the scope check and the
gates do not apply to what is typed there. While a run is live, magi-web asks for an acknowledgement first.

*In the code:* [`security.md`](security.md), [`architecture/pods.md`](architecture/pods.md),
[`architecture/web.md`](architecture/web.md); `compose.yaml`, `docker/docker-proxy/`, `docker/runner-pi/magi.ts`,
`runtime/pi.py`, `pods/hostsafe.py`, `redaction.py`, `state/secret_gate.py`, `mcp/proofcheck.py`, `mcp/pocguard.py`,
`web/terminal_routes.py`.

## Kinds of work, target owners and modes

Three choices shape an engagement. The first two are made when it is created and never change.

The **kind of work** says what the engagement is for. It sets the order of the work, the checklists and the documents.

| Kind of work | `work` | For | Documents besides `analysis.md` |
|---|---|---|---|
| flag hunt | `flag-hunt` | the flags of a practice box or a CTF | `writeup.md` |
| pentest | `pentest` | the assets in scope, every target covered | `executive-summary.md`, `report.md`, `inventory.md`, `ledger.md` |
| external surface | `external-surface` | a wide surface, listed first and tested once promoted | as a pentest |
| red team | `red-team` | an objective reached unnoticed, without full coverage | as a pentest |
| code audit | `code-audit` | the source of a pinned version, tested on local instances only | `report.md`, `ledger.md` |
| OSINT | `osint` | open sources about a subject, without contact | `dossier.md` |
| bug bounty | `bug-bounty` | research within a program's published rules | `deliverables/index.md`, one report per finding, `inventory.md` |

`inventory.md` is delivered only when the inventory holds something.

The **target owner** says whose the target is, and so how careful the harness is: the gate policy, the scan rates, the
unknown-host policy and the handling of secrets.

| Target owner | `owner` | Modes, default first | Secret detector | What the run created is |
|---|---|---|---|---|
| a client's assets | `client` | `supervised`, `auto` | on | removed at the end |
| a bug bounty program's | `program` | `supervised`, `auto` | on | removed at the end |
| a lab, a disposable practice target | `lab` | `ctf`, `supervised`, `auto` | off | listed in the debrief |
| the operator's own | `own` | `supervised`, `auto` | off | listed in the debrief |

Any kind goes with any owner. A kind of work can only tighten what the owner allows.

The **mode** says who answers the gates:

| Mode | Gates | For |
|---|---|---|
| `supervised` | the operator answers those the owner's policy leaves open | anything real |
| `auto` | answered without the operator, mostly by denial; the run pauses at what only the operator can decide | unattended runs |
| `ctf` | mostly approved and logged; the scope grows by itself to what the target leads to | disposable labs, which are the only owner that allows it |

*In the code:* [`architecture/gates.md`](architecture/gates.md#modes); `content/work/`, `content/owners/`,
`engagement/profile.py` (`WorkProfile`, `OwnerProfile`), `state/modes.py` (`MODES`).

## Settings that matter

Two files hold the settings. `harness.yaml` is for every engagement: models, roles, budgets. `engagement.yaml` is for
one: scope, rules of engagement, mode. An engagement can override the budgets, the roles and a few other settings. An
edit takes effect in a running run, and an invalid one is logged and leaves the last good settings in force.

![Where a setting comes from: engagement.yaml over the owner's and the work's files, over harness.yaml, over the built-in defaults](images/settings.svg)

These are the ones to know before a first real engagement:

| Setting | What it does | Default |
|---|---|---|
| `bindings`, `roles` | the models, and which role uses which ([models](models.md)) | none; a run needs them |
| `budgets.max_cost_usd` | the spend at which the run stops and asks | 0, no ceiling |
| `budgets.max_concurrent_handlers`, `max_handlers_per_host` | handlers at once, in the run and on one host | 8, 6 |
| `scope.in`, `scope.out` | the scope | empty |
| `scope.unknown_hosts` | the unknown-host policy | the target owner's; `add` in `ctf` |
| `scope.names` | whether the harness's scans may tell the archives, Microsoft and public resolvers the scope's names | `internal` where the scope holds a private network, else `public` |
| `roe.window`, `roe.blackout` | when workers may run | always |
| `roe.rate_limit_rps` | requests per second to the targets | none |
| `roe.refused` | the kinds of step that are never taken, in any mode, and never asked about | none |
| `roe.crack_lists` | the word lists a hash may be cracked with offline without a question | none |
| `roe.logins` | how often one account may be logged in to, over every worker, tool and scan | none, but what a client's recorded lockout policy leaves |
| `roe.reserved_accounts` | the accounts nobody logs in to or changes, in any mode | none |
| `roe.prohibited` | what the workers must not do, and the harness's scans once the planner has read it against them: technique classes, or sentences of the brief | none |
| `roe.scan` | the pipelines' rates, whether they may try passwords, what their probe may send, and which never run | the target owner's |
| `roe.auto_approve` | the kinds of gate an `auto` run approves by itself | none |
| `roe.fixtures` | `own`: changes to the run's own objects need no question | `off` |
| `roe.depth` | `recon`: only look; `testing`: also test | `testing`, except a client's or a program's external surface |
| `admission` | what makes a host a target | by kind of work and scope ([above](#what-becomes-a-target)) |

The Settings pages and `magi config show --eng <owner>/<slug>` show every setting with the value in force.

*In the code:* `config/defaults.py` (`BUDGETS`, `COORDINATOR_KEYS`), `config/schema.py`, `engagement/settings.py`,
`engagement/models.py`.

*Read next:* the [walkthrough](walkthrough.md) follows one run, [`operating.md`](operating.md) covers the day-to-day
work.
