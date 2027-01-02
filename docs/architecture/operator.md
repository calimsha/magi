# Operator commands and the console

What the operator does to an engagement or to the stack is a registry command, defined once and offered by the console, the CLI and the web. The console adds the planner's thread, where the operator talks to the planner and approves the commands it proposes, and a run view, which shows what the run is doing. Edits of the configuration files stand outside the registry: the settings pages and `magi config` write `harness.yaml`, and the web has an editor for the text of `engagement.yaml` and `brief.md`.

## Operator commands

A command names one operator action. It carries an argument model, a rule that says when it is available and a confirm level: none, a confirmation, or the engagement's slug typed. An argument can raise the level: `stop --now` asks for a confirmation where `stop` does not.

The availability rule reads the state of the engagement and never the arguments. An action whose availability depends on a choice of the operator's is therefore two commands. While a run is live `pod down` is refused, and `pod down!`, available only then, takes a reason for the audit line. The host commands that would break live work have a forced form of the same kind, such as `runtime restart!`, which is available at any time.

A command that acts on one thing, a row to hold or a gate to decide, can declare its targets: every value it may name, each with the reason it is not taken now. The web offers those it takes and shows the reason for the others, and a planner's proposal that names another is refused with that reason. The reason says what is so of the thing and what would make the action possible, as in "it is covered: reopen it first".

Every command also says what it does in words for an operator who does not know the code: its name as a verb and an object, one sentence, when it takes effect, and which command takes it back, which need not return what the act replaced. The help of the console and of the CLI prints the sentence, and the web draws its buttons, forms and confirmations from all four.

An argument that names a thing, such as a row, a facet, a skill or a credential, says which. Each thing has one reader of its *candidates*, the values there are, each under a name a person knows it by. Some hang on another argument, as the facets do on the row, so a command can say for each what it takes given the arguments before it. That is asked only when a form is filled in and is no part of availability.

The server does not rely on what a front-end showed. It checks the arguments, the availability and the confirmation when it executes a command, and writes one `cmd.<slug>` audit line with what came of it. A command run from a planner's card names the card there.

Two families of commands exist. An engagement's commands cover its run, goals, rows, gates, scope, standing orders, settings, credentials, notes, reports, pod and life. The host commands act on the stack, whichever engagement's console they are typed in: the runners, the model test, the cool-downs, the compose stack, the Exegol wrapper and the audit sweep. The planner may propose no host command.

A few reads and maintenance functions belong to the host CLI alone, such as `magi runtime conform` with its partial runs, `magi runtime versions` and `magi runtime pins`. `conform start` runs the first for every binding, as a job where coordinators run, and answers once it has started.

`runtime update` reinstalls the component it names, whatever its version. With `--all` it takes every running component whose version differs from its latest release, and one whose version cannot be read is named and leaves the command unfinished.

*In the code:* `src/magi/commands` (`Command`, `Command.candidates`, `Targets`, `READERS`, `core.execute`; `candidates.py`; `host.py`: `_guarded`, `Forced`; `ops.py`: `_pod_guarded`, `_pod_forced`), `cli/registry.py`, `web/api/settings.py`.

## The gateway's record

An engagement that sets `pod.gateway` has a gateway between its pod and the network, which writes down what passes it. Under `record` it lets everything through and marks what `enforce` refuses, but for a private address that the engagement's VPN does not lead to: that is refused in both modes. The record lies in `gateway/out/`, outside the pod's reach and outside the ledger: `contacts.jsonl` holds the contacts, a refused one again each second while it goes on, one that `enforce` would refuse every 30 seconds, and is turned at 200 MB with one older file kept, `web.log` a line for each web request the gateway read or session it passed on unopened, and `state.json` whether anything was left out.

`magi gateway report` turns it into a list the operator can act on. If the record is not whole, the first lines say so: contacts past the gateway's limits, names past the number it keeps, or lines that a rotation may have dropped. What was refused, or would have been, follows by reason and destination, with how often, when, on which ports and under which names; past 500 destinations for one reason the rest is counted. Beside each stands the job that was running at the first contact and its command. When several ran at that moment the report names each of them, because the gateway sees the pod and not the process. With none, the contact came from the harness itself or from a shell of the operator's. Contacts from outside on ports nobody booked come after these, and last the HTTPS requests read inside that ended in a 502 or a 503.

Where the gateway carries a VPN, a line before the list names the domains whose names it asks at the client's DNS server alone and those it asks there first ([`pods.md`](pods.md#behind-a-gateway)).

Times are UTC. `--since` takes a clock time or a full stamp, and a run that ends leaves a line in the journal with its count and the command that lists it. A path is shown as it was sent, without the query the gateway cut.

Some of these hosts are only missing from a list: a third party that a pipeline asks, a mirror that an install downloads from. `--rows` prints those names as the rows to add, under the file each belongs to, `content/pipelines/<name>.yaml` or `harness.default.yaml`. A name that the scope, a rule or a list already covers is left out, an excluded one included. Where something else ran at the same time, the row carries a comment naming the candidates. The command writes no file, so what a gateway opens is still decided by a reviewed commit.

*In the code:* `exec/gateway_report.py` (`report`, `rows`, `counted`), `exec/gateway.py` (`contacts`, `web`, `last_state`, `kept_from`, `inside_domains`), `state/runs.py` (`Runs.jobs`), `commands/ops.py` (`gateway report`), `coordinator/closeout.py` (`journal_gateway`).

## The web history

The lines of `web.log` are also what a session and the operator look requests up in: `web_history` serves them to handlers, scouts and reviewers, and the Activity tab lists them under Web. Both read one page of 50 at a time, newest first, and beside each line stands the job that was at work as the request went out, told by its span as the report tells it. A filter holds a line to its host, its method, its status, its verdict, its job and any part of its path.

What the gateway did not open shows a host, an address, sizes and times. With `pod.gateway_tls` at `paths` that is all HTTPS but the sessions of hosts with forbidden paths, and the first line of a list says so.

With `all` the gateway keeps the contents too. Its recorder, a program beside Squid, is handed each request and each answer that Squid opened, and writes them to one file an exchange, under the id of its line. The file holds the bytes as they passed, cookies and tokens included, so a request can be sent again exactly. A body of text is kept up to its first megabyte; of any other, and of what is longer, the length and the sha256 stand. At 5 GB the oldest exchange leaves for the newest.

The web does not wait for the recorder. One that ends is started again within a second, one that does not answer for five seconds is ended, and meanwhile requests pass without it; an answer that was passing through it at that moment can be cut short. The keeper looks for the file of each line and counts those that have none, so the first line of a list says since when the contents are kept, and from when to when some are missing. A target is asked for gzip at most by a client that takes gzip, since that is what can be read back.

A session sees what every session and pipeline of the engagement sent, for the hosts its own scope check holds; a line on another host is dropped and counted. The operator sees every line. Both read a line and an exchange as they passed, secrets included.

A line opens to its exchange, the request beside the answer. A session gets the request in the form the `request` tool takes. To ask again, changed or not, it calls `request`, or as a handler writes a command, and either passes its checks as any call does. An exchange with no contents says why, and which job sent it. A finding whose proof cites an exchange shows it on its page with the marker's line marked.

*In the code:* `exec/web_history.py` (`Filter`, `page`, `opened`, `shown`), `exec/gateway.py` (`exchange`, `hold`), `mcp/tools_history.py` (`HistoryTools`), `web/tabs/activity.py` (`frag_web`, `frag_exchange`), `docker/gateway/recorder.py`, `docker/gateway/keeper.py` (`History`).

## Live commands

A live command acts on the work of a run. It is recorded in the ledger when the operator gives it, as a `request`, and applied from there; the file `coordinator.cmd` only wakes the coordinator, which reads the open requests at every beat. The operator is told the position of the record and what it is bound to, and nothing is said of what the run will make of it.

What a request is bound to decides when it lapses. A command that a session takes is bound to the session its row runs at that moment, and is refused when the row runs none. `stop`, and a command on a worker that no row names, are bound to the run that is live. The rest is bound to the engagement. A word that decides a gate, such as a `reopen` of a held row, also names the opening of the gate it was read from, so it decides nothing once that gate was decided or opened again.

With no run live, the command itself applies what it recorded, except a gate decision and a `stop`: these wait for the next run's first pass.

| Command | Effect |
|---|---|
| `stop` | ends the run: starts nothing more, waits for the handlers, scouts and reviews in flight, and cancels what still runs after 300 seconds |
| `stop --now` | cancels every worker in flight at once; the stages stay resumable |
| `stop --signal` | a fallback that sends SIGINT to the coordinator process, which cancels every session in flight |
| `finish [note]` | closes out with the goals as they stand, in the run that is live or the next one, until `finish-withdraw` takes it back; it needs a confirmation, and its answer names the goals left unmet |
| `cancel <target>` | ends one worker. Named by its row, a handler ends with its helpers and its shells and jobs, and the row is held until `reopen`; a tunnel that other rows work through goes on. A scout's row is held too. A reviewer, a reporter or a finished row's session is only ended, and a review stays owed. Named by its id (`su-1`), such a tunnel ends for good, whoever works through it ([`sessions.md`](sessions.md#pod-work)) |
| `hold <row>` | holds the row and ends its session; its shells, tunnels and jobs keep running |
| `defer <row>` | sets the row aside and ends its session; a row that is closed already stays closed |
| `reopen <row>` | releases a held row, or puts a deferred or closed one back to work |
| `prioritise <row>`, `prioritise-clear <row>` | works the row before the others until it closes, or takes that back; one a model refused stays last |
| `steer! <row> <text>` | ends the session's turn and makes the text its next prompt; with no session running the text waits on the row |
| `handback <row>` | ends the session's turn with the prompt to hand back; a session that then ends its turn without a hand-back, while no gate holds it, is retired |
| `retire <row>` | ends the handler's session; a fresh one continues the stage from the ledger |
| `budget <worker> +N` | raises a running session's tool budget by N calls |

`finish` decides the engagement, where `stop` only ends a run. While it stands no stage, scout, helper or review session starts, and the planner takes no turn but to answer the operator. A `reopen`, a new goal or a steer is recorded as ever, and its answer says that nothing starts until the finish is withdrawn.

A word on a row that has child rows goes to each of them that takes it: a host to its lead rows, a repository to its audit surfaces.

`steer!` is the short spelling of `steer --interrupt`: it is typed, and the web offers `steer` alone, with the interruption as a choice while a session is at work. `steer` without `--interrupt` interrupts nothing. It records an instruction on a row, or on every row with `*`, and the row's sessions read it once, at their next tool result, turn boundary or resume. It lives for the stage it reaches; a standing `order` is what outlasts a stage. It releases no hold, so on a held row it waits for the next session. On a finished row that nothing works no session would read it, with `--interrupt` or without, and it is refused. A range or a list that several scouts read in parts takes no steer, and the refusal names `order` in its place.

`answer <target> <option> [<text>]` picks one of the options an ask offers. `approve` and `deny` pick the only option that approves or denies, and are refused, naming the options, where an ask has several or none ([`gates.md`](gates.md#asks)).

*In the code:* `coordinator/commands.py` (`submit`, `command_event`, `append_command`, `admit_alone`, `Commands.admit`), `state/requests.py` (`stands`), `coordinator/live_commands.py` (`COMMANDS`, `ON_SESSION`, `RowWord`, `read_in_parts`), `commands/ops.py` (`_steer`, `_stop`, `_cancel`, `_on_row`, `_finish`), `commands/runs.py` (`RunManager.stop`, `cancel`, `signal`), `execute_live` in `coordinator/loop.py`, `coordinator/reconcile.py` (`Effects.stop`, `cuts`), `runtime/turnloop.py` (`_trip_wrap_up`), `state/holds.py` (`REFUSES`).

## Receipts

A request is recorded when the operator makes it, and one receipt settles it. Whoever holds the coordinator's lock writes the receipt, the live run or, with none, the command itself: `applied`, in the same write as the events the act asked for; `refused`, with the sentence that refused them; or `lapsed`, with a reason from a closed set, such as its run or its session having ended. While a command makes, stops or removes the pod it holds that lock, and it settles what was asked meanwhile as it ends.

An edit of the settings or the scope has a receipt too, from the next run or the live one. It says that the run took every such record up to a position. A session already running can still decide by the older ones: its own record says which settings its calls go by, and a session that keeps no such record, a reviewer's or a reporter's, stays at those it was launched under.

`applied` does not mean read. A command to a session becomes a record that the session reads, and the session's own cursor says when it did.

The surfaces print this state and never keep their own. `magi status` and the console's `/status` list the requests not yet settled, the last five that were, and each open gate with what it waits for. The Settings page marks each setting with whether the run applied it and which live sessions have read it. The timeline says what became of each request.

*In the code:* `state/receipts.py` (`REASONS`, `standing_lines`, `answered_lines`, `setting_marks`, `session_reads`, `row_decisions`), `state/models.py` (`Receipt`), `Commands.settle`, `coordinator/gates.py` (`standing`), `web/tabs/settings.py` (`_marks`).

## The planner's thread

A line typed in the Planner tab that starts with `/` is a command. It runs through the registry, or belongs to the console itself: `/status` and `/help`. The line and its result are recorded in the thread, a secret argument as its length alone; a command that moves or removes the engagement records nothing. Any other text is a message to the planner.

![What wakes the planner, its one turn, and what it may and may never do](../images/planner.svg)

The planner answers when its session is on, as `coordinator.planner_session` says ([`sessions.md`](sessions.md#the-planners-session)). While it is off, a message is refused with the reason.

An engagement has a single thread. It holds the session's turns, the operator's messages, the typed commands with their results, the gates that wait for the operator, and a line for each change of the standing orders, those read from the brief included, and of the planner's picture. The gates and the change lines are posted by a live run's pass, never by magi-web.

The thread is a file under `threads/`, and the ledger holds none of its text. Losing it loses the messages not yet answered and the open cards, but no wake, no directive and nothing the planner recorded. On an engagement that gates secrets every text is redacted before it is written.

The thread is also the queue of messages: an operator's record that no turn names is waiting. A turn of the planner's session that is at work takes it with the result of its next call, and in a live run with none at work it opens one ([`sessions.md`](sessions.md#the-planners-session)). When no run is live, or the run's heartbeat says it does not answer messages, magi-web starts a process for them where runs start, `magi turns`. It runs one turn after another while a message waits, then ends. One turn lock per engagement keeps its turns and a run's apart. A turn outside a run also holds the coordinator's lock, so a run started meanwhile is refused, as is a command on the pod, and a request recorded meanwhile is admitted as the turn ends. While the pod is being made, a message waits until that is over. When a turn's process is killed, its record is ended as interrupted and its messages wait again, so that one whose answer was not written whole may be read twice. A turn that was stopped, or that no model answered, keeps its messages, which the thread shows as unanswered.

The process outlives the web that started it. A page that shows a waiting message with no turn at work asks for the answer again, so a message is answered whatever stopped before. When a turn cannot start, because the engagement or `harness.yaml` does not load or no runtime can be built, the process ends with the reason as the last line of its log, `planner.out`, and the page shows that line above the input. The message stays in the thread.

How a turn picks its binding, resumes or replaces its session and what it reads first is told in [`sessions.md`](sessions.md#the-planners-session).

In a turn outside a run the planner has read-only tools, over the ledger, the coordinator log, the engagement's files and a repository's source, beside its own picture and `propose`. None of them writes a file, runs a command or contacts a target. A turn of the run's coordinator also has the directives, the tools through which the planner directs the run. One that takes effect does so as the planner's own event.

The spend of the turns that messages opened is kept apart: it does not count toward the ceiling at which the run asks for more, `max_cost_usd`, and has none of its own.

*In the code:* `engagement/threads.py` (`post`, `begin`, `read`, `waiting`, `interrupt`, `HELD`), `web/assistant.py` (`send_message`, `answer_waiting`, `follow_message`), `commands/runs.py` (`RunManager.answer`), `cli/run_cmd.py` (`turns`), `web/console.py` (`run_typed`), `commands/console.py` (`redact`), `coordinator/turns.py` (`turn`, `refusal`), `coordinator/answer.py` (`Answer.take`), `coordinator/thread.py` (`Posts`, `parts`), `coordinator/planner.py` (`Outside`), `coordinator/lock.py` (`TurnLock`), `coordinator/directives.py` (`TABLE`), `mcp/tools_console.py`, `mcp/tools_planner.py`, `config/schema.py` (`planner_session`), `config/defaults.py` (`PlannerDirective`).

## Proposals

The planner runs no operator command. In a turn that holds a message of the operator's it can propose one with `propose`, which puts a card in the thread for the operator to approve. In `supervised` mode some of its directives become cards too, from any turn of the run ([`sessions.md`](sessions.md#the-planners-session)).

A proposal is checked when it is made. Its command must be one the planner may propose, its arguments must parse, the command must be available and must take that target now, and the target must be a real one and not `*`. The planner may propose the live commands, `approve` and `deny`, and the commands on a row's order, stages, leads, inventory and standing orders. It may not propose `answer`, a command that asks for the slug typed, or the reset of its own picture. On an engagement that gates secrets a card's free text is redacted, and a line that the redaction would still change is refused.

A card is bound to what it was checked against: a gate decision to that opening of the gate, a command to a session to that session. Approving a card sends only its identity. The stored arguments then run as any command does, with the availability read again. A card whose session has ended runs nothing and is settled as refused, and one whose gate has been decided or opened again decides nothing. A claim in the thread makes sure that a card approved twice runs once. An approved card means that the command ran; what it recorded can still lapse, like any request.

A card of the planner's never lifts a denial: the approval of a gate that a denial of the operator's stands against, or one by its opening, is refused from it. His own approval of that gate lifts the denial, in the thread as in Needs you, and so does a typed line.

With the session on, a live run posts each gate that waits for the operator in the thread. The posting holds the step and what a decision covers, which is worded once, from the gate's recorded facts and never from its step. While the gate waits, the web draws the gate itself in the posting's place, as the ledger holds it, and an answer there runs the gate's command as in the run view ([`web.md`](web.md#the-planners-thread)). Once the gate is decided the posting keeps whose decision it was, the operator's or the gate policy's, and the option picked or the text he answered with.

*In the code:* `commands/cards.py` (`check_proposal`, `checker`, `PROPOSABLE`, `free_text_redacted`, `unstorable`), `web/assistant.py` (`approve_card`, `dismiss_card`, `session_gone`), `engagement/threads.py` (`claim`, `settle`, `sweep`, `approving`, `settle_posting`), `coordinator/thread.py` (`Posts`), `coordinator/directives.py` (`Card`), `state/gate_ask.py` (`shown`).

## Run view

The run view is what the client's Overview shows. It is built from one read of the ledger and one read of the coordinator's status, and has three parts.

- The gates that await the operator, each with its row's objective and last hand-back. Gates he has answered and no pass has applied, and gates the gate policy decides at its next pass, are listed apart. A decision is sent with the opening and the ledger it was read in, so it falls on that opening of that ledger alone.
- The run: whether it is live, why the last one ended, its phase, its goals with their standing, how many cleanups are owed, the coordinator's notices and the live workers, each with the row it works on.
- The last entries of a timeline of event lines written as short sentences, with routine runs folded together.

What the registry offers for one row, with its state as a sentence, its last lines and its gates, is in the target's detail. When a view reads again is told in [`web.md`](web.md#the-client-and-the-api).

*In the code:* `web/gates.py` (`pending_gates`, `yours`), `web/console.py` (`run_view`, `at_work`, `card`, `timeline`), `web/tabs/targets.py` (`detail`), `web/api/reads.py` (`inbox`, `status_model`, `plan_model`), `state/receipts.py` (`gate_rows`, `row_decisions`).

*Read next:* [`gates.md`](gates.md), [`sessions.md`](sessions.md), [`web.md`](web.md).
