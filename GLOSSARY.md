# MAGI

The words that MAGI's documents, its web pages and its prompts use in a sense of their own. An entry says what the word means here; how the thing works is told in the documents the head of each section names. `_Avoid_` lists words that mean something else here, or nothing.

## Engagement

What the operator sets before a run: [`docs/engagement-files.md`](docs/engagement-files.md) and [`docs/architecture/engagement-directory.md`](docs/architecture/engagement-directory.md).

**Engagement**:
One piece of security work with its own scope, rules, ledger and results.

**Engagement directory**:
Where an engagement's files live, `<root>/<owner directory>/<slug>`. An archived one is moved under `<root>/_archive/` and is only read.
_Avoid_: project

**Kind of work**:
What an engagement is for: a flag hunt, a pentest, an external surface, a red team, a code audit, OSINT or a bug bounty (`work` in `engagement.yaml`, one file each in `content/work/`). It sets the default goals, the checklists and the documents of the close-out. It is chosen when the engagement is created and never changes.
_Avoid_: engagement type, profile

**Target owner**:
Whose the target is: a client, a bug bounty program, a lab or the operator himself (`owner` in `engagement.yaml`, one file each in `content/owners/`). It decides how careful the harness is, and never changes either.
_Avoid_: owner alone (a credential and a cleanup item have an owner too)

**Rules of engagement**:
What the operator permits and limits, the `roe` section of `engagement.yaml`: the depth, the request rate, the hours of testing, the techniques, the credentials he provides.

**Scope**:
The destinations an engagement may contact: the entries of `scope.in`, less those of `scope.out`, with the scope rules added since.

**Scope rule**:
An allow or a deny of one host or pattern, recorded beside the scope's own entries by the operator, by the decision of a gate or by the coordinator.

**Login-only host**:
A host the workers may reach to log in and never test (`scope.login_only`), such as a sign-in service that is not the client's to have tested. A finding on it is out of scope.

**ASN entry**:
A scope entry that names an autonomous system (`AS64496`). It allows no address by itself: the operator confirms the prefixes the system announces, and those become entries of their own.

**AD domain entry**:
A scope entry that names an Active Directory domain by its DNS name. It covers the names under the domain but makes no target; the machines to test are entries of their own.
_Avoid_: domain entry (a web domain)

**Scan policy**:
What the harness's own pipelines may do and at what rates, and which of them never start: the `scan` block of the target owner's file, any field of which `roe.scan` replaces.

**Depth**:
How far a run goes (`roe.depth`). Under `recon` it only looks: no handler starts and no host becomes a target. Under `testing` it tests. The operator can change it while the run is live.
_Avoid_: mode (who answers the gates)

**Brief**:
Two things. The engagement's brief is `brief.md`, the operator's description of the work, which the planner reads at the start of a run; once it has, no other session reads it whole. A row's brief is the part of a session's first prompt that says what the ledger holds about its row.

**Goal**:
What the engagement is for, one sentence on the ledger (`G-1`). A *result* goal, such as reading a flag, is met when it is declared; the *coverage* goal is met by itself once the work on every row is over. The brief, the kind of work and the operator state goals, and so does the planner from a record of what the run found.
_Avoid_: objective (a stage's), flag (one kind of result)

## The run

From `magi run` to the debrief: [`docs/architecture/run.md`](docs/architecture/run.md).

**Coordinator**:
The program that drives a run. It is code and no model: it starts every session, chooses the row, the objective and the binding, and applies the gate policy. One coordinator at a time holds an engagement.

**Ledger**:
The engagement's record, `magi.db`. Every finding, decision and change of plan is an event added to it, and what the run knows is read back from it. Beside the events it keeps the list of sessions and what they used.

**Pass**:
One round of the coordinator's loop: it reads the ledger, settles what ended and starts what is due.
_Avoid_: tick (the code's word)

**Pod**:
The engagement's Exegol container, where the commands of the workers run, but for those that run in the side container.

**Runner**:
The container that holds the agent client (pi) in which every model session runs.
_Avoid_: agent, CLI

**Stack**:
MAGI's own containers: the coordinator's (`magi-core`), the web's (`magi-web`), the runner and the two proxies to the Docker socket. The pods are not part of it.

**Host agent**:
The small service on the operator's machine that does what the containers cannot, such as creating a pod or installing a tool.

**Preflight**:
The checks at the start of a run, before any worker: what the pod can reach, whether its address is the one expected and whether the provided accounts log in. The failed checks are put to the operator at one gate.
_Avoid_: health check

**Run phase**:
Where a run stands against its goals: *working* while a goal is unmet, *settling* once all are met, *finishing* once the operator ended the engagement.
_Avoid_: status

**Settling**:
The phase after the last goal is met. The sessions in flight go on, and the run starts only what it still owes: records, revisions, consolidation and, where the target owner asks for it, cleanup. Close-out follows.

**Finish**:
The operator's decision that the engagement is over as it stands, whatever its goals. No more work starts, the sessions in flight are asked to hand back, and the run closes out. It holds until the operator withdraws it.
_Avoid_: stop (it ends a run and decides nothing about the engagement)

**Standstill**:
A run with an unmet goal that can start nothing and has nothing left to wait for. It normally puts that to the operator as an ask, and never closes out for that reason.
_Avoid_: stall (one row without progress)

**Close-out**:
The end of a run whose goals are met or that the operator finished: the last reviews, then the documents are written, reviewed and copied to the engagement directory, then the debrief.

**Debrief**:
`debrief.md`, the run's account of itself for the operator: how it ended, what was found, what was not tested, what it cost.

**Bound run**:
A run of a single row and the rows under it (`magi run --row`), to try one target. It has no planner and closes out nothing.

**Hold of the run**:
What keeps the whole run from starting sessions: a stop, the finish, the goals met, the hours the rules of engagement allow, the spend ceiling, or the depth `recon`. Each lasts as long as its cause and keeps back only the sessions it concerns.
_Avoid_: hold of a row (a gate on one row), pause (how a run ends)

**Session admission**:
The check the coordinator makes before it starts a session for a row, a review or the planner. It reads the holds of the run and what the row still waits for.
_Avoid_: admission alone (how a host becomes a target)

**Run metrics**:
The figures of a run, computed from its ledger: sessions, model calls, tokens, cost, refused tool calls and how long gates waited. `magi state metrics` prints them.

**Run property**:
Something every run must show of how it went, numbered in [`docs/run-properties.md`](docs/run-properties.md). The *invariant* of a property is the reader that looks for breaches in a ledger. A breach is reported and stops nothing.

**Run account**:
One document on where a run's time, money and the operator's attention went. The debrief ends with it and `magi state account` prints it.
_Avoid_: report (a document of the close-out)

**Milestone**:
A step a worker achieved or a finding a review accepted, with the time and the spend up to it. A goal's milestone is the first achieved step that names the goal.

**Journal entry**:
A line of prose in the ledger for the operator to read, for what no other record says. The coordinator writes most of them, and `magi note` adds one of the operator's.

## Sessions and models

Who works and within which limits: [`docs/architecture/roles.md`](docs/architecture/roles.md), [`docs/architecture/sessions.md`](docs/architecture/sessions.md) and [`docs/models.md`](docs/models.md).

**Session**:
One conversation of a model with the harness, for one role. It can be resumed after its end, with what it already read.

**Role**:
What a session is for: planner, handler, scout, generator, screen, cve, reviewer or reporter. The role is the first thing that decides which tools the session gets.

**Worker**:
A session the coordinator started to do a piece of work, whatever its role.

**Handler**:
The role that tests. A handler session works one row, a stage at a time, and hands back at the end of each stage.

**Helper**:
A session that does one task beside a row's handler, mostly at the handler's request: a scout, a generator (it writes exploits and payloads), a screen (it drives a graphical session) or a cve (it researches a product's known vulnerabilities).

**Scout**:
The role that looks and does not attack: it maps a repository, reads the hosts a scan found, or looks at one host the operator picked. A handler can also ask for one.

**Planner**:
The role that directs the run without touching a target. It reads the brief, orders the rows, plans their next stages and answers the operator, always through records the coordinator applies.

**Reviewer**:
The role that judges what others wrote: finding drafts, accepted findings rated high or critical (the confirmation), the verdict of a row and the documents of the close-out.

**Reporter**:
The role that writes the documents of the close-out.

**Hand-back**:
The call by which a worker ends its work and says what was done. A handler's also says what comes next on its row and may state the row's verdict.

**Binding**:
One model under a name of its own in `harness.yaml`, with its thinking level, its price and its limits. Roles name bindings, never models.
_Avoid_: model (for the binding)

**Chain**:
The bindings a role may use, in order: the primary one, then the fallbacks. Work that fails on one binding moves to a session on the next, and the move is a *hop*.

**Family**:
A name bindings share in `harness.yaml` when their models come from the same maker and refuse the same things. A refusal passes over the whole family, and a reviewer is chosen from another family than the author's unless the operator allows otherwise.

**Pick**:
Two things. The binding chosen for a session from its role's chain. Or a host the operator picks from the recon's results, for a scout to look at a lead there.

**Stage class**:
What a session is for as far as the choice of a model goes: recon, exploit, audit, cve, review or report. `harness.yaml` can give a role another binding for a class.

**Driver**:
Two things. The part of the harness that talks to a runner's client. And the part of the coordinator that runs the pipelines a row's steps name.

**Conform**:
The test of a binding against what the harness needs of its model and runner (`magi runtime conform`). *Binding health* is what the last test showed. As a rule a binding that failed is passed over until a later test clears it.

**Provider cool-down**:
A pause on the bindings of a provider that refused a payment, hit a rate limit or is down. Where the provider limits each model apart, a rate limit pauses that model alone. Every engagement honours the pause, and the operator can end it.

**Guardrail block**:
The record that a model refused a handler's work on a target. Its whole family is passed over for that target's handlers.

**Refused slice**:
A stage a model refused to do. The coordinator runs it again on the next family of the chain; when none is left, the `blocked` gate asks the operator.

**Vouch**:
The operator's approval of a `blocked` gate: he answers for the work, the blocks on the target are lifted and the stage is tried again.

**Session ending**:
How a session ended: with a hand-back, waiting at a gate, retired by the harness, on an error, on a refusal, and so on. Each ending has a cause.

**Cause**:
Whose doing an ending is: the work's, the provider's, the runner's, the harness's or the operator's. Only an ending the work caused counts against its row.

**Limiter**:
The harness limit that cut a session short, such as the context line, the tool budget or a long silence.

**Not started**:
The ending of a session the run turned away before it opened, for instance because the operator had stopped the run. Nothing ran and nothing is charged. On the web's pages the words mean a row nobody worked yet, or an engagement that never ran.
_Avoid_: cancelled (a session cut after it opened)

**Empty turn**:
A turn the provider billed output for that brought no text and no tool call.

**One-shot turn**:
A single prompt that asks for an answer and no hand-back, such as the planner's reading of the brief.

**Fixed prompt**:
What a session sends with every model call before any work: its system prompt and the definitions of its tools. The *working context* is everything else.

**Context line**:
The size of the working context at which a session is retired. A worker gets a wrap-up turn first, and the work goes on in a fresh session.
_Avoid_: context limit, compaction

**Mark**:
A share of the context line. A session past it is advised to leave the material of another skill to the next stage, and that stage starts in a fresh session.

**Ceiling**:
Three things. The *context ceiling* is the share of the model's window at which a session is cut at once, without a wrap-up turn. The *cost ceiling* is the spend at which the run asks the operator. The *attempt ceiling* is a row's.

**Wrap-up turn**:
The last short turn a session gets to hand back what it already has, after a limit or at the request of the operator or the planner.

**Eviction**:
The replacement of an old tool result, in what a session sends to its model, by a line that says where to read it again.
_Avoid_: compaction

**Stage material**:
The skill pages a stage is worked from. A fresh session gets them in its first message.

**Continuation**:
What a resumed session is told when its row's next stage begins: the new stage, what changed since its last turn, and the decisions and orders in force.
_Avoid_: resume prompt

**Lookup**:
Three things. A handler's read of one part of its own row's brief, by `row_read`. A scout's question to the pod's name resolver about a host, the tool `lookup`. And the research of one product's known vulnerabilities by a cve helper.

**Marker**:
Two things. In the prompt files, a line `<!-- fact: values -->` that says which sessions read the part under it. In a proof, the line of output that shows the claim.

**Work calls**:
The calls of a handler session that ran something in the pod, counted by the harness. A row with no work call and no recorded attempt carries no verdict.

**Progress window**:
The last calls of a session, looked at for progress: did the ledger gain a finding, a credential, a step achieved? Where its role allows it, a session that reaches its tool budget with progress in that window gets a *budget extension*, more calls up to a ceiling.

**Pod work**:
The jobs and terminals a session started in the pod. Those of a row's handler pass to the row's next handler session and are ended when the row gives them up, but for a support that another row is worked through; those of any other worker end once its session is over and will not be resumed.

**Listener**:
A port of the pod booked by a worker to receive a connection back from a target. It goes back once nothing in the pod listens on it while no session of the row is at work: one booked for its purpose only when the row is closed or cancelled, and one booked by its number, as SMB needs 445, whatever became of the row. A row that was refused such a number waits for it.

**Support**:
A job of the pod that holds an interface by which the pod routes a network, such as a tunnel's proxy, and so carries the work of every row whose host lies there. It has an id (`su-1`) and is `up` or `down`, as the pod shows it. It goes on when the row whose session started it closes, for as long as another row is worked through it. While it is `down` the rows behind it start nothing, and one row, as a rule the one that made it, repairs it. A network that two repairs left down is given up, and each row behind it builds a way of its own.

**Reach**:
What the pod can do toward a host: `direct` (a connection succeeded), `via <proxy>`, `unrouted` or `unknown`.
_Avoid_: probe (alone, see the inputs' probe)

## Rows and stages

How the work is cut and which piece goes next: [`docs/architecture/tracks.md`](docs/architecture/tracks.md) and [`docs/architecture/stages.md`](docs/architecture/stages.md).

**Coverage row**:
One line of the ledger's coverage: a piece of work with a state, attempts and a verdict of its own. The web calls it a target.

**Row states**:
*Untouched* (nobody worked it), *in progress*, *covered* (closed with a verdict), *deferred* (set aside, not covered) and *revisit* (a closed row reopened because something new was learned). A held row keeps its state.

**Coverage verdict**:
What the work on a row came to when it closed: `finding`, `clean` (nothing was found), `enumerated` (its hosts were listed and none was tested), `exhausted_budget` (it ran out of tries with ideas left) or `exhausted_transient` (failures that may pass stopped it). An open row reads `not_reached`.

**Host row**:
The row of one host. It holds the checklist steps about the host, and is worked beside the rows of the host's leads.

**Lead row**:
The row the run opens for one lead of a host, `10.0.0.5#f-012`. Its sessions work that lead alone.
_Avoid_: lead (the claim itself)

**Track**:
A row under another for one part of its work: a host's lead rows, a repository's audit surfaces.
_Avoid_: sub-target

**Audit surface**:
A repository's track: one class of flaw, one business module or one suspicion to follow through the code, `<repository>#ssrf`. The repository row itself is worked by no handler until its surfaces are done.
_Avoid_: component (a part of the code on the map)

**Repository surface**:
A repository's row or one of its audit surfaces: a row whose handler reads code in the pod. Every other row is a *live row*, also when the target's source code is known.

**Business module**:
The part of an audited repository an entry-point file belongs to, named by the route prefix the file declares or else by its directory.

**Gate census**:
The count, in an audited repository, of the authorization checks and the dangerous calls its code holds. It tells which surfaces to open. The gates here are checks in the audited code, never the operator's gates.

**Landing**:
The record that a repository's scout is over, with what the gate census counted. The audit surfaces are opened from it.

**Seed row**:
The row of a network, a wildcard or the list of named hosts, whose hosts go to the inventory. The harness's own pipelines find and scan them, scouts read what these stored, and no handler works it.
_Avoid_: container (the code's word)

**Decomposition parent**:
The row of a network or a wildcard that a scout maps and whose hosts become rows of their own: a network's as each is recorded, a wildcard's once, after its scout. This is the other way to work a wide scope, without an inventory. More hosts than a set number wait for the operator.

**Row names**:
The names one row answers to: its scope item, its host, and the host names the map places on it. They decide which row a record belongs to.
_Avoid_: aliases

**Hold of a row**:
A pending gate that keeps a row's next stage from starting: the operator's own `/hold`, or an ask of the coordinator's, for instance because the row makes no progress, ran out of tries or was refused by every model. The row stays open and keeps its pod work.
_Avoid_: hold of the run

**Unserved row**:
A row whose stage no binding is left to run, or whose sessions the harness itself kept breaking. A `fault` gate holds it and names the cause. When every model refused the work, the `blocked` gate holds it instead.

**Place**:
Two things. Among rows that wait for a handler, a row's place is what its next stage is about: the first steps, a lead or the later steps, in the order its kind of work sets. The first stage of a row that nobody worked goes before all of these. Among the hosts of an inventory, a host's place is its position in the list of hosts.

**Stage**:
One piece of a row's work with one objective, from its start to its hand-back. Several sessions may serve one stage.
_Avoid_: phase

**Start**:
The start of a handler session as the ledger admits it. It either begins a stage, in a fresh session or a resumed one, or goes on with the stage in course.
_Avoid_: spawn (the event that records it)

**Stage marker**:
The event that began a stage. It identifies the stage: what a steer or an approval is tied to is read from it.

**Default stage**:
What a row does next when the planner says nothing: the stage its hand-back named, else the first thing the row owes.

**Stage for open facets**:
The stage the coordinator composes itself when a hand-back named none: one lead, or a few of the row's open checklist steps that need the same skill.

**Planned stage**:
The next stage of a row as the planner or the operator recorded it. It starts nothing by itself: it waits until the row may start.

**Spent stage**:
A stage that a gate's decision or a steer of the operator's had woken, and whose hand-back then named nothing to do next. No session starts it again, and the row goes on with another stage.
_Avoid_: exhausted (what the tries on a facet are)

**Revise stage**:
The stage that answers a reviewer, or the operator, who sent finding drafts back. It corrects the drafts and says nothing about the coverage.

**Consolidation stage**:
The last stage on a repository, once its surfaces are finished. It combines accepted findings into chains and settles the dead ends still in doubt.

**Stall**:
Several stages of a row in a row without anything new learned. A gate then holds the row and asks the operator whether to go on or set it aside.
_Avoid_: standstill (the whole run), stuck (a row whose session moves to another model)

**Notes**:
What a hand-back leaves for the row's next session, which reads them at its start.
_Avoid_: the operator's notes (what the operator wrote to the ledger)

**Pipeline**:
A fixed series of tool runs written in `content/pipelines/`. The harness runs most of them itself, without a session; its results are recorded by the harness.

**Skill trigger**:
A fact on the ledger that makes the harness give a row the skill pages about it, such as a service or a language found there.

**Skill hint**:
A line the harness adds when a host's handler records a service, a credential or a finding that skill pages it has not opened are about. It names those pages.

**Install request**:
A worker's request for a tool, Debian packages or an audited project's Python requirements (`tool_request`).

**Toolchain**:
What one programming language needs to build code in the pod: compilers, build tools and package managers. A code audit asks for the ones its repositories use.

## Facets, attempts and dead ends

What a row must settle and what was tried: [`docs/architecture/stages.md`](docs/architecture/stages.md#attempts-and-facets).

**Facet**:
One thing a row must settle (`FT-12`). It is open, waiting (a session said it does not apply), closed, ruled out, dormant or withdrawn. The coordinator does not close a row as covered while a facet that counts is open or waiting.
_Avoid_: task, item

**Origin**:
Who opened a facet: a checklist (`content`), the gate census, a session, the planner or the operator.

**Closer**:
What closes a facet, named when it opens: a fact in a given form, a record of the ledger, or a try that reaches it.

**Checklist**:
The steps a row must settle, kept with a skill (`checklist.yaml`) or with a kind of work. Each step says when it applies, what it is about, what closes it and which pipeline answers it, if one does.

**Declared facet**:
A facet the coordinator opened from a step of a checklist, also called a step.

**Step's pipeline**:
The pipeline a checklist step names. The harness runs it before any session is asked for the step, and a session gets the step only when the run leaves it open.

**Ruling**:
The word of the planner or the operator on a facet: accept or refuse a "does not apply", rule the facet out, or reopen it. The planner cannot undo a ruling of the operator's.
_Avoid_: approval (of a gate)

**Rank**:
The planner's order of the open facets, one list for the engagement. A row's facets are worked and shown in that order; it does not decide which row goes next.

**Attempt outcome**:
How a try at a facet ended: `achieved`, `advanced` (a step toward it), `failed`, or `structural` (it cannot work here). A failed try counts against the facet and the row.

**Attempt ceiling**:
How many counted tries a row may have before an ask for more holds it. The operator answers, or in a `ctf` mostly the gate policy. A row reopened because something new was learned gets a few more by itself.

**Spent facets**:
Said of a row on which everything a try could settle was tried or ruled out, with nothing achieved. No further stage is made for those facets.

**Owed record**:
What a live row must still write down before it moves on: for each thing achieved, the finding or why it is none; for each account that runs commands on the host, the checks of what it gives access to.
_Avoid_: checklist

**Evidence**:
Two things. What the ledger gained on a target, such as a port, a fact, a credential, a finding, a dead end or a step achieved: it is how progress is measured, and recording the same thing twice adds nothing. And the files a finding rests on, under `evidence/` in the pod.

**Dead end**:
A record that something cannot be reached on a target (`DE-3`), which tells later sessions not to try it again. A *transient* one failed for a reason that may pass, a *structural* one cannot work. A structural one, and on a code audit any, is a *claim* until another session confirms it. The operator may *lift* one the harness or the network caused, and a finding that disproves one *refutes* it.

**Condition**:
What would undo a dead end, recorded with it or added later by the planner: a sentence and its *wait*. When the ledger shows what the condition waits for, or somebody names the finding, the lead, the fact or the credential that meets it, the dead end is *met*: the way is open again.
_Avoid_: precondition (what a finding needs)

**Wait**:
What kind of thing a condition waits for: a *right* the run can use, an open *port* of the target, a host the *scope* does not hold, or a *judgement*, which may be the client's to give. The coordinator sees the first three by itself, and a judgement is somebody's to make.
_Avoid_: account wait, decision wait (what a row waits for)

**Dormant facet**:
A facet nobody works for now: a conditional dead end names it, or its pipeline waits for `roe.depth: testing`.

**Business object type**:
A kind of record the users of an application create, such as an invoice or a ticket. The map says of each whether the run can create one, and each opens a step on the row of its web host.
_Avoid_: object (one such record)

**Chain link**:
How the run came from one thing it gained to the next, with the technique, the finding that makes it where one does, and the credential if one was used. Each end is an access, a secret that was used or the effect a finding shows. While a finding it names awaits review the link is *waiting*, outside the path until acceptance. A wrong one is *taken back*: its *link status* is then `failed`. A `hypothesis` stands in older ledgers alone.
_Avoid_: hop (a session's move to another binding)

**Helper booking**:
The record of one task given to a helper, by a handler or by the coordinator. Its end is recorded as the *helper return*, with what the helper found.

**Surface host**:
The host whose screen (RDP, VNC) a screen helper drives. Only one screen helper works on a host at a time.

**Scout's assignment**:
The one thing a scout session is started for: a repository, a network or a list of hosts, a host the operator picked, or a handler's task.

## Hosts and the map

What was found and which of it is a target: [`docs/architecture/scope.md`](docs/architecture/scope.md#admission-and-promotion) and [`docs/architecture/ledger.md`](docs/architecture/ledger.md#the-inventory).

**Map**:
What the ledger knows of the engagement's hosts and source components: names, addresses, ports, facts and entry points.

**Fact**:
One `name=value` pair on a host or a component of the map, such as `reach=direct`. The names the code reads have a fixed form for their value, and other names are taken as written.

**Observation**:
What the harness reads out of a tool's output by itself, such as hosts, ports, facts, assets or shares. It is never a finding, a credential or a change of scope.

**Auto-ingest**:
The recording of a job's output as observations when the job ends, without a tool call of the session.

**Artifact**:
A large tool output kept whole in the engagement directory, of which only the lines that matter are recorded. The *table* a pipeline leaves is one.

**Directory**:
What the ledger holds of the Active Directory domains found: their users, groups, computers, certificate authorities and certificate templates, each a *directory object*. No password is among them.

**Shares**:
The SMB shares of a host, with what each account that tried could read or write.

**Admission**:
How a host becomes a target. Under `map` the scope naming it is enough, and so is being found alive in a network of the scope, though some wait for the operator's word first. Under `inventory` it takes a promotion.

**Inventory**:
The assets found under a wide scope, kept apart from the coverage: host names, addresses and URLs, with whose they are and what answers there. Being in it makes none of them a target.
_Avoid_: map (what is known of the hosts technically)

**Promotion**:
Making a host of the inventory, or a name in scope that has no row yet, a target of its own. It adds nothing to the scope. For a finding draft or a document the word means its copy from the pod to the engagement directory.

**Inventory checkpoint**:
The ask at the end of a recon, shown as "Recon complete": what was found, what the recon could not see, and whether to close out or keep the engagement open for promotions.
_Avoid_: checkpoint alone (the ask after a number of handler stages)

**List of hosts**:
The hosts of the inventory and the map in the order in which they deserve a look. The order comes from the client's own mark on a host, from `content/rank.yaml` and from what the harness's scans recorded, never from a session's opinion.

**Signal**:
A reason to test a host early, one row of `content/rank.yaml`: something a scan saw there, such as a page that lists files, or that the client named the host. It proves nothing.
_Avoid_: finding

**Band**:
A heading of the list of hosts, over the signals of one weight: the client named the host, a flaw was seen, a sign of a flaw was seen, and so on down to the hosts that answered nothing.

**Floor**:
The line in the list of hosts below which nothing suggests a flaw. The planner needs a reason to ask for a host below it.
_Avoid_: proof floor (a severity)

**Label**:
A word beside a host in the list to filter by, such as test or production, mail or sign-in. It does not change the order.

**Cluster**:
Hosts of the list that are the same thing many times over. The first stands for the others.

**Refused**:
In the list of hosts, a host that turned away every page the scans asked for: something is there and was not seen. Elsewhere the word means a call, a record or a request the harness did not take.

**Not seen**:
A host the scans were meant to reach and did not, so that nothing is known of it.
_Avoid_: nothing answers (it was reached, and nothing was open)

**Found on the way**:
A host that turned up during the work, for instance in a certificate or a page, and that the scope does not name as a target. As a rule no scan touches it until it is put in the scope.

**Closed group**:
A host that answered at first and then began to refuse the harness, with the hosts that share its CDN or address. The coordinator denies them all until the operator opens the group again.

**Reading**:
Two things. A scout's reading is its one line on a host of a list: what stands out there, or that nothing does. The planner's reading is what a turn of the planner learns of the ledger since its last one.

**Part**:
The hosts of a list one scout gets to read.

**Detection family**:
What a scan's match is about, apart from its severity: a published vulnerability, a debug page, weak encryption and so on, one row of `content/families.yaml`.

**Client inventory**:
`inventory.md`, the list of the hosts found, written for the client from the scans' records.
_Avoid_: inventory (the ledger's own)

**Check of the signals**:
A table of the debrief: for each signal, how many hosts showed it and how many of those turned out to hold a finding. It helps the operator order `content/rank.yaml` and changes nothing by itself.

**Inputs table**:
What a crawl learned of a web port: every address, method and set of parameters it saw. The *reactions table* then says what each input answered to the probe.

**Known endpoint**:
An input of a target that a document, an API description or the audit of its source code names, whether a crawl saw it or not.

**Probe**:
The pipeline that sends the listed inputs of a web application one harmless value of each kind and compares the answers (`app-react`). What it may send is the scan policy's to say. The *reach probe* is another thing: it asks whether the pod can connect to a host.

**Comparison of accounts**:
The pipeline that asks the records one account's pages list as that account, as the other accounts and as nobody, and says who got the owner's record (`app-access`). Its result is the *access table*.

**Request (a scout's)**:
An HTTP request a scout describes and the harness sends, to a host of the scope. One that only reads goes at once. The scout of a host the operator picked may also ask to send one with a body, which waits for the operator. A request that attacks, signs in or deletes is refused.

**Published check**:
A template of nuclei that a scout names and the harness runs. One that only reads runs at once. One that sends a body waits for the operator, and one that signs in, guesses or writes files is refused.

## Findings and proofs

What a flaw becomes on the ledger and how it is reviewed: [`docs/architecture/reviews.md`](docs/architecture/reviews.md) and [`docs/architecture/worker-tools.md`](docs/architecture/worker-tools.md#a-findings-proof).

**Lead**:
A claim that something may be wrong, with what its author read or where it was imported from. It is numbered like a finding (`F-12`) but is none, and is counted and reported as one only once a proof is there. A lead must be answered: by a finding, a try, a dead end or a ruling. One that stays unproved is listed under what was not tested.
_Avoid_: finding, candidate

**Lead topic**:
What a host's lead is about, one row of `content/leads.yaml`. It helps choose the skill pages the lead's first session gets, and a session that records a lead is first shown the host's open ones of the same topic.

**Short name**:
The few words a list shows for a lead or a dead end. The id identifies it, never the name.

**Finding**:
A flaw of a target recorded on the ledger (`F-12`), normally with a severity, a draft that describes it and the review of that draft.

**Finding draft**:
The file a worker writes for one finding, `findings/<file>.md`. The reviewer's verdict is about it.

**Draft version**:
A draft with exactly the content a reviewer was given. A verdict holds for that version only, and only an accepted version is published.

**Root cause**:
The one flaw a finding is about, as a short name its author gives. A second draft with the same root cause on the same host is filed under the first finding.
_Avoid_: category, CWE

**Fix site**:
The place where the patch belongs, in code `path:function`. A second draft on the same host with the same fix site is filed under the first finding.

**Cited code**:
A block of code in a draft whose first line names its file and lines. Where the harness has the repository it compares the two, spacing aside, and does not record a finding whose block differs.

**Occurrence**:
The flaw of a finding at one place: the finding's own draft, or one of its instances.

**Instance**:
The same flaw at another host or fix site, numbered under its finding (`F-7.2`).
_Avoid_: duplicate

**Entry point**:
Another way to the same flaw at the same place, such as a second page behind one missing check (`F-7.e1`). On the map, and in the gate census, the word means where a program takes its input.

**Precondition**:
Something a finding needs that its author did not show, such as a feature that must be switched on.
_Avoid_: condition (of a dead end)

**Chain finding**:
A finding whose impact comes from several others put together. The others stay findings of their own.

**Proof**:
What a finding points at to show the flaw: the output of a command, an evidence file or an exchange, and a line in it, the *marker*.

**Proof marker**:
A random value the harness gives a worker to plant on a target, so that its return in an output proves something. The marker of a proof may also be a line the target printed by itself.

**Proof state**:
What the harness found at a proof: `none` (no proof is given), `checked` (the marker is there, in the output or the evidence file of a command it knows or in the answer of an exchange) or `claimed` (it could not establish that). `checked` does not say that the claim is true.
_Avoid_: verified

**Proof grade**:
What a checked proof shows, weakest first: `reached` (the target answered), `accepted` (it took the request) or `effect` (the flaw changed or gave something that would not have been there without it).

**Demonstrated**:
Said of a finding with a proof of grade `effect`. A finding without one is still reported, as present and with its effect not shown.
_Avoid_: confirmed, verified

**Proof floor**:
The severity from which a finding needs a checked proof to be recorded (`roe.proof_floor`).

**Evidence write**:
The harness's record of each evidence file a job changed, with its digest. It ties the file to the command that made it.

**Claim check**, also claim review:
The part of a review that reads the output a proof points at and says whether it supports the claim. It may lower the grade of the proof and never raises it.

**Confirmation**:
The second review of a finding accepted as high or critical, by a reviewer of another model family. It keeps the severity, lowers it or sends the draft back. A severity the operator gave it keeps.

**Verdict review**:
The review of a row's coverage verdict before the row closes with it, on the kinds of work that ask for it. A rejection sends the row back to work.

**Review feedback**:
A reviewer's request for changes, or his rejection, as the row's session reads it.

**Standing question**:
A question the code-audit skill has a session ask of a suspect piece of code where it applies, such as whether an outsider can get there.

## Documents and cleanup

What a run leaves behind: [`docs/architecture/run.md`](docs/architecture/run.md#close-out) and [`docs/architecture/reviews.md`](docs/architecture/reviews.md#deliverable-review).

**Deliverable set**:
The documents a close-out produces: `analysis.md` and those the kind of work names, such as a report and an executive summary.

**View**:
A document rendered from the ledger: the executive summary, the report, the inventory and the ledger document of most kinds of work. No session writes it, though the first two take their prose from the reporter. Its findings are numbered in its own order, `V-01`.
_Avoid_: template (what the reporter fills in to write a document)

**Report text**:
The prose of the rendered summary and report, recorded on the ledger by the reporter: for each accepted finding a description, the business risk and two remediations, and for the engagement an executive summary.

**Selection**:
What a render takes from the ledger: the lowest severity and proof grade, one entry per root cause or per occurrence, and for whom.

**Cut**:
The documents the operator has rendered for a selection of his own (`report render`), kept under `renders/` and apart from those of the close-out.

**Round**:
One review of a document of the close-out, counted from 1. In one close-out a document gets two; one sent back twice is published with a banner that says so.

**Attachment**:
An evidence file a document for the client cites. A code audit delivers it with the report, under `attachments/`.

**Internal name**:
A name that means something only inside an engagement, such as a finding's id, a job's id or a path under `evidence/`. No document for a client holds one.

**Scrub**:
What keeps internal names out of a client's document: a text that holds one is refused when it is recorded, and left out or refused when the document is rendered.
_Avoid_: redaction (which hides a secret)

**Not tested**:
The section of the debrief and the reports that says, target by target, what the run left out and why.

**Ineligible class**:
A kind of finding a bug bounty program does not pay for (`roe.ineligible`). The reporter judges whether a finding is of one, and if so writes no report for it and lists it in the index's appendix.

**Cleanup item**:
Something a run left on a target that somebody must remove or undo, or a state it registers before changing it there (`cl-4`). It is *owed* until that is done, and the target's other rows are shown it.

**Cleanup waiver**:
The operator's decision to leave cleanup items where they are.

**Removal decision**:
The operator's word on deleting something from a target that the run cannot show it made itself, taken at a `destructive` gate.

**Fixture**:
An object a handler registers before it creates it on a target, such as a test account, with how to remove it (`fx-3`). It is a cleanup item from then on. Its handler may remove it without asking.
_Avoid_: artifact (a thing found or recorded afterwards)

**State change on a fixture**:
A change a handler makes to a fixture of its own row, its creation included. The engagement's `roe.fixtures` can allow these without asking the operator, except for an object its author could not remove afterwards.

**Capability**:
The permission to build fixtures with what an accepted finding makes possible, decided once for that finding. As a kind of cleanup item, the word means an access the run still holds on a target.

## Accounts and credentials

Who may log in as whom: [`docs/architecture/tracks.md`](docs/architecture/tracks.md#test-accounts) and [`docs/architecture/worker-tools.md`](docs/architecture/worker-tools.md#the-credential-guard).

**Account**:
An identity named on the ledger: a name with its realm, which is a directory, a host or one service of a host. Two accounts of one name are two until a record ties their realms.

**Credential**:
A secret somebody provided or a worker found. The ledger holds a reference to it, never the secret itself.

**Credential use**:
Giving a credential to a command that contacts a target. A credential a worker found is decided once, for every row and every host in scope, and until then its use waits at a gate. A test account follows rules of its own.

**Outcome**:
What came of a login: it was refused, it got in and how far, or nobody could tell. It says who tells it: a tool, the harness's login check, or a session. A session that used a credential owes one for each host before it hands back, unless a tool's output gave it.

**Try**:
A login as it is counted before it is sent: one password for one account of a realm, a repeated password too. One with a credential that the record shows opened there is none.
_Avoid_: attempt (a stage of a row's work)

**Limit on logins**:
How many tries one account gets in any so many minutes, over every session, tool and scan. It comes from the brief or the operator, or from the lockout policy a run recorded. Where two hold, the stricter does, and without one no login is counted.

**Reserved account**:
An account the client keeps to himself. Nobody logs in to it or changes it, in any mode and whatever was approved.
_Avoid_: denied credential (the operator's decision on one credential)

**Right**:
What an account may do at a place: log in, run commands, or administer. The place is a host, one service of it, or the directory it serves, so an application's administrator has no right on the host the application runs on. A right is in doubt once a tool was refused where the account got in before, and ends when a session says that it no longer holds.
_Avoid_: capability (what a finding makes possible)

**Foothold**:
One thing the run holds: a host, a place on it, which is the machine or one service, and a level, such as running commands. It lists every account that has that level there; reading data and sending requests from a place are levels without an account. It is lost when nothing behind it stands any more, or while the path to its host is down.
The phase `foothold` of a checklist and the facts `foothold.<check>` are named after the word and mean something else: the steps that open with the first attempt, and the answers to the checks an account owes.
_Avoid_: access, position, shell

**Way**:
The steps that led to something the run gained, from the outside or from a start that nobody knows. A *step of a way* is a foothold, a secret that was used or an effect that a finding shows. Where a step started is recorded, or worked out by code, which then says so.
_Avoid_: path (Path is the page that draws the ways), kill chain

**End**:
What a way leads to: a goal for a result that was met, or a step whose accepted finding of high or critical severity is demonstrated. To administer a machine is a step like any other and no end of its own.
_Avoid_: target, objective

**Derived credential**:
A token or a key a handler got by logging in with another credential. It needs no approval of its own once the first one has it.

**Test account**:
An account of an application the engagement may use for testing, provided by the operator or created by a worker. An account found on a target is not one.

**Shared account**:
A test account several sessions may use at the same time.

**Single-session account**:
A test account on which a second login ends the first. One row at a time logs in, during its *login turn*, and every row uses the session it recorded.

**Exclusive account**:
A test account one row uses at a time, with every session of it.

**Account lease**:
The right of one row to an exclusive account while its session runs. The other rows are refused the account until it ends.

**Account wait**:
A row that waits for an account, or for the login on one, that another row has for now. Nobody is asked, and the row starts again when it is free.

**Decision wait**:
A row that waits for the answer to another row's gate.

**Run identity**:
The account a tool ran as, such as `guest` for a listing of shares, read from its output or its command.

## Scope check

How the harness decides whether a command may go out: [`docs/architecture/scope.md`](docs/architecture/scope.md).

**Scope check**:
The check of a worker's command before it runs. It reads the destinations the command names. One the scope excludes is refused, and one it does not hold is left to the unknown-host policy, but for an address kept for examples, which belongs to nobody.

**Walk**:
The one reading of a command line that every check asks: its words, its commands, and the programs and scripts inside them.
_Avoid_: parse

**Position**:
Where a name stands in a command line: which command it belongs to, and which argument or option. The position decides whether the name is a destination.

**Own name**:
A dotted name that belongs to the language it is written in and is no host, such as a column in a SQL statement.

**Reserved name**:
A name under `.example` or `.invalid`, which nothing can resolve. It is never a destination.

**Special address**:
An address that is never a target, such as loopback, link-local or multicast.

**Remote pane**:
A terminal of a worker that is logged in on another machine, so that a command typed there runs on that machine and not in the pod.

**Host variable**:
A shell variable that stands where a host belongs. The check looks for the assignment that gave it its value, on the same line or earlier in the session.

**Unknown-host policy**:
What happens to a destination the scope does not hold: it is refused, put to the operator, allowed, or, in a `ctf`, added when the target itself led there.

**Side container**:
The container beside an engagement's pod where a target's code runs: `magi-side-<slug>`. It has the tools of the pod's image and the taken tree, and no network, credential or other file of the engagement.

**Taken tree**:
What was taken from a target and a program is made to open or run, under `/workspace/taken`. A command that names a path there runs apart, in the side container.

**Gateway**:
The container an engagement's pod sends its traffic through when `pod.gateway` is `record` or `enforce`. It follows the rules file and holds no ledger. Under `record` it lists what the rules do not open, under `enforce` it refuses it. With a VPN it refuses in both what goes to a private address by no tunnel. A client's or a program's new engagement on a remote target starts with `enforce`.

**Rules file**:
What the scope admits, written out for the gateway: `gateway/in/rules.json`. It speaks for the pod, so it holds what any session may reach, and the third parties the harness's own scans ask. magi-core keeps it in step with the ledger and the settings.

**Web history**:
What the pod asked of the web, as the gateway recorded it: a line for each request it read and each session it passed on closed.

**Exchange**:
A request and its answer, kept whole by the gateway under the id of their line in the web history while `pod.gateway_tls` is `all`.

**Shared address**:
An address of a CDN or a web application firewall, which serves other parties' sites beside the target's. A host is held to stand on one while the latest answer a scan recorded of it names such a service. A machine at a cloud is its owner's alone and is not shared.

## Gates and modes

What waits for the operator: [`docs/architecture/gates.md`](docs/architecture/gates.md).

**Mode**:
Who answers the gates. In `supervised` the operator does. In `auto` nobody is there, and what he has not approved in advance is mostly denied. In `ctf`, a disposable lab, most gates are approved and logged.
_Avoid_: depth (how far the run goes)

**Gate**:
A question that must be decided before a step is taken, by the operator or by the gate policy. It belongs to a row or to the whole run, and is pending, approved or denied.

**Gate policy**:
The rule that decides each kind of gate: it waits for the operator, is approved and logged, or is denied. It comes from the target owner, the kind of work, the mode and what the operator set.

**Refused step**:
A step of a kind the engagement rules out whole, by `roe.refused`. It is never taken and nobody is asked for it, in any mode and whatever was approved before.
_Avoid_: denied step (a decision on one gate), ban (a rule in words)

**Ask**:
A gate that puts a question to the operator with answers to choose from. As a directive of the planner's, `ask` puts such a question.

**Option**:
One answer an ask offers, with what choosing it does.

**Subject**:
What a worker's gate is about, in a fixed form: a burst, a public exploit to build, an endpoint or an object of the target. Gates that name subjects are compared by them and not by their wording.

**Approval**:
An approved gate for as long as it holds. Most approvals *lapse* with the stage that asked: one of a change or a deletion covers the steps of its kind until then, any other its one step. Some stand for good on a host.

**Lapse**:
The end of an approval, a pending gate, a steer or a request because what it was tied to is over.

**Gate answer**:
What the call that asked returns: approved or denied when the decision came within a few seconds, else that the gate is recorded and the session waits.

**Decisions block**:
The part of a prompt or a tool result that tells a session what became of its gates.

**Access ask**:
The question a handler leaves when it needs an access to the target that it lacks. The row goes on with other work meanwhile.

**Target block**:
What stopped a scout at its target, such as an address filter. The row is held until the operator answers.

**High or critical path**:
Said of a gate whose step serves a lead or finding rated high or critical. An unattended run that would deny it for want of an answer keeps it for the operator.

**Burst**:
A command that sends 100 requests or more to one host with no pause, or 10 that each may try another password, or that runs a tool made for guessing. It needs the approval of a `noise` gate, which covers that kind of burst on that host.

**Bulk delete**:
A command that deletes things it does not name one by one, anywhere but among the pod's own working files. It waits for the operator in every mode, unless `roe.refused` rules it out.

**One-use ask**:
The question a guard puts to the operator about one command: a bulk delete, or on a client's or a program's target a command that stops a machine or a service, floods, or destroys a store or a tree whole, among the pod's files too where they are not the worker's own. His approval lets that command run once.
_Avoid_: burst (many requests that serve a test, approved for their kind)

**Brute-force guard**:
The guard that keeps guessing passwords for last, and refuses to crack any until the operator approved it, at a gate or by a word list his brief names.

**Login guard**:
The guard that counts the tries of each account where a limit on logins holds, and lets no command log in to a reserved account.

**Manual control**:
The operator's own terminal or desktop in the pod while a run is live. What he types there passes no check.

## The planner and the console

How the planner directs and the operator talks to the run: [`docs/architecture/sessions.md`](docs/architecture/sessions.md#the-planners-session), [`docs/architecture/operator.md`](docs/architecture/operator.md) and [`docs/architecture/web.md`](docs/architecture/web.md).

**Planner's thread**:
The conversation in the Planner tab, one for an engagement: the operator's messages, the planner's turns and the gates posted to it.
_Avoid_: assistant, chat

**Turn**:
One prompt to a session and everything the model does until it stops. For the planner, one reading of the run and what it directs from it.

**Directive**:
A record by which the planner steers the run, such as `queue`, `stage`, `lead` or `steer`. The settings say which take effect, and in `supervised` mode some wait for the operator as a card.
_Avoid_: command (the operator's)

**Queue**:
The planner's order of the rows that wait for a handler, up to 20. The operator's `/prioritise` goes before it.

**Wake**:
Two things. For the planner, a record that opens a turn, such as a hand-back or an ask left to the operator; its kind is the *wake cause*. For a row, something its session must read, which makes the row due to start again.

**Batch**:
The records that woke the planner and that one turn reads together.

**Question (a handler's)**:
What a handler asks the planner about its own row (`ask_planner`). It opens no gate, and the answer comes as a steer.

**Steer**:
An instruction to a row's sessions from the operator, the planner or the harness, for one stage. A running session reads it at its next tool result, and a row at rest when it starts again.
_Avoid_: message

**Standing order**:
A restriction that lasts until the operator lifts it, for the engagement or for some rows. The operator or the planner records it, or the harness for a sentence of the brief, whose order is the operator's and ends with the sentence. The sessions it concerns read it as they start and whenever they are resumed.
_Avoid_: steer (it lasts one stage)

**Limit**:
A restriction the planner attaches to a stage or a steer, with the source it comes from. A *limit* of a session is another thing: see limiter.

**Picture**:
The planner's own summary of the engagement, which it rewrites as it goes and reads again in a fresh session.

**Planner's status**:
What the planner tells the operator of the run in plain words: where it stands, what comes next, why, and what holds it up.
_Avoid_: picture (the planner writes that for itself)

**Interrupt**:
A word that stops the turn a handler is in: the operator's `/steer!`, `/handback` and `/retire`, or the planner's directives of the same effect.

**Notice**:
What tells the sessions in flight that the run is ending or its hours are over.

**Shared intel**:
The credentials, findings, leads and facts that rows of one host or one repository pass to each other as they are recorded.

**Message kind**:
How the planner classed a message of the operator's: a question, knowledge, a direction, a restriction and so on.

**Act**:
Something the operator did that the run must carry out, such as a command or a changed setting.

**Request**:
The record of an act the coordinator still has to carry out. For a scout, see its own entry.

**Receipt**:
What became of an act: applied, refused or lapsed.

**Proposal**:
A command the planner suggests, shown as a card. It runs only when the operator approves it.

**Audit trail**:
The log of the operator's commands and of the web's requests that change something.

**Run view**:
What the Overview page shows of a run: how it stands or why it ended, what waits for the operator, the phase and the goals, who is working, and the timeline.

**Target card**:
What the Targets tab says of a row now, with what the operator can do about it.

**Timeline**:
The run's events as short sentences, routine ones folded together.

## Words on the web pages

The pages speak the operator's language, while the ledger, the command line and the documents keep their own words. The page's word for each value of the ledger is in `src/magi/web/words.json`; this table gives those a reader could not guess.

| On the page | In the documents |
|---|---|
| Target | coverage row |
| Needs you | the pending gates that wait for the operator |
| Holds the run | a gate the whole run waits for |
| On hold, Set aside | a held row, a deferred row |
| On hold by you | the operator's own hold of a row |
| Replace the session | `retire` |
| Cannot go on | the `fault` gate |
| Stalled | the `stall` gate |
| Out of tries | the `attempt-ceiling` gate |
| Out of fresh starts | the `spawn-budget` gate: too many fresh sessions without progress |
| Model refused | the `blocked` gate |
| The scout is blocked | the `target-block` gate |
| Needs access, Choose the way on | what a blocked hand-back asks; the run also needs access, in one question, for the hosts with a login that lack two accounts of a role |
| Outside the scope, New host found | the `scope` and `new-host` gates |
| Risky step | a `noise`, `state-change`, `out-of-scope`, `active-interaction`, `disclosure` or `destructive` gate |
| Build with a finding | the `capability` gate |
| Change a fixture | the `state-change-own` gate |
| Same-family review | the `family` gate: no reviewer of another model family is left |
| Recon complete | the inventory checkpoint |
| Nothing left to run | the standstill |
| Out of tries, transient errors exhausted, not reached | the verdicts `exhausted_budget`, `exhausted_transient`, `not_reached` |
| Goals met, settling | the run phase *settling* |
| Tries | attempts |
| said not to apply | a waiting facet |
| waiting for a condition | a dormant facet |
| a question on a target (Targets tab) | a facet |
| Claim confirmed, Claim not confirmed | a lead whose finding holds, and one a dead end or a try closed |
| Reported by one session | a dead end that is still a claim |
| reached, got closer, cannot work here | the attempt outcomes `achieved`, `advanced`, `structural` |
| Lead, proof owed | a lead |
| Sent back for changes, Changes asked | the review `revise` |
| Endpoint answered, Request accepted, Demonstrated | the proof grades `reached`, `accepted`, `effect` |
| Also on | the instances of a finding |
| Compromise chain | the chain links |
| Report pages | the deliverable set |
| Other versions of the report | the cuts |
| Ask first, Follow the target | the setting values `gate` or `gated`, and `add` |
