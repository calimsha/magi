# The web interface

magi-web is the operator's browser interface: a Vue client served at `/app` over a JSON API at `/api`. The only page the server renders itself is the sign-in page in front of both. The server trusts nothing the client shows or sends: every request is authenticated, and every action is checked again on arrival. The properties the access rules guard are stated in [`../security.md`](../security.md).

## The client and the API

The client is built in a stage of the magi-core image's build, and only the built files reach the image. The server answers a path under `/app` with the built file it names, or else with `index.html`, whose router reads the route. A built file under `assets/` is cached for good, and `index.html` is never stored. A path under `assets/` that names no file is a 404, as is every path before the client is built.

The API answers JSON, except for its server-sent streams. An engagement's resources sit under `/api/e/<dir>/<slug>`, where `<dir>` is the owner directory. The others belong to no engagement: the inbox of pending gates, the engagements index, the archive list, the audit trail, and what the System page and the harness settings read.

Three kinds of read answer the client's pages. A tab's read returns its model. A fragment is a part of a tab that is read on its own, such as `counts` or one page of a list. The remaining reads return one thing whole: a finding, a report page, a target, a pod file. The server pages the long lists of findings, hosts, events and notes; the shorter ones arrive whole and the client folds them.

### Versions and tags

A view can declare what it is built from: the parts of the ledger it reads, by the names the change feed gives them ([`ledger.md`](ledger.md)), and what it reads elsewhere, such as a settings file, with a version for each. Its version is made of the ledger file, the generation of its snapshot, where each declared part was last touched, and the versions of the rest. The answer carries an ETag over that version and the request, and a request that holds the tag gets `304 Not Modified` with nothing built. A write that touches none of the declared parts leaves the tag as it was.

So a view that starts to read something new must declare it, or it is shown stale. A view that shows what has no version, such as the pod, a listing of files or the engagement's frame, declares nothing and is built on every request. The availability of the commands is built on every request too, since it can ask Docker for the pod's status.

A tag also holds the server's start, so a restart answers none given before it. The browser stores no answer: the client keeps the last 48 tagged bodies itself and hands the same object out on a 304, so a view that shows it redraws nothing. While one read of a URL is under way, the requests that follow share a single further read.

### What the pages rest on

The pages name the ledger's values in the operator's words, but for the Activity tab, which keeps the ledger's terms. `web/words.json` holds the words, one per value and vocabulary, and the client's code holds none. A value the file lacks is shown as the ledger names it.

A pending gate is one card wherever it is shown, the conversation with the planner included. The card says who asks, the planner, the worker on a target or the run, then gives the question and everything the server says a decision covers, whole and in the server's order, then the answers. An ask that takes the operator's own words has `Yes` and `No`, which send that word, a line for any other text and `No answer`; while the line holds a text, `Yes` and `No` are off, so that no text is lost. What an answer does is the server's sentence: an option's own, or for a gate without options what approve and deny do on its kind. It is the button's title, which a screen reader reads as its description, and it stands beside the button where the word does not say it. An answer is a press on its button; Enter in the line answers nothing. An answer that asks for a confirmation gets it in a dialog.

The findings, the leads, the dead ends and the hosts are lists of short lines made by the server, in groups with their counts. A line opens a pane, which is a read of its own. The figures and badges come from the one small read `counts`, whatever a list's filter.

The run's phase has one reading, `layout.phase_shown`: the live coordinator's from its heartbeat, else the ledger's. The planner's work has one reader too, `state/views/plan.py`, which the status lens, the debrief and `magi state facets` share with the web; `GET …/plan?row=` narrows its facets to one target. A host the operator picked is read as [`tracks.md`](tracks.md#a-picked-host) says and counts in no figure of the targets.

Settings › Files shows the brief sentence by sentence, in its own order and under its own headings, each with the setting or the standing order it became and the sessions that holds for. Beside a rule stands what keeps a run to it: code, or, for `roe.allowed`, `roe.prohibited` and a standing order, only the model that reads the words. The marks come from the ledger: `setting.set` and `order.add` name the sentences they were read from, `setting.set` with the items of a list that each brought, and the page judges no sentence itself. Whose sessions read a setting is the table that the prompts are written by. A sentence that nothing in force names is the planner's alone, and how many those are stands first. A setting the operator has changed or taken back says so, and so does an order the operator withdrew; what was taken back or withdrawn no longer counts for its sentence. In a setting that is a list, a sentence holds as long as an item it brought is there, whatever else the list gained or lost. A sentence that says nothing beyond a target, an account, a goal or an endpoint which the engagement holds shows what it names; the reading says which these are, and the intake's marker keeps them. They are counted after the planner's own, and a switch shows either group alone. When nothing such a sentence names is in force any more, it counts as the planner's alone. A brief that was not read as it stands is shown without marks.

The report segment lists the other versions of the report, with the action that makes one. Only a regular Markdown file directly in the engagement's `renders/` is listed or served, never a symlink or a dotfile, and any other name is a 404.

*In the code:* `web/api/__init__.py` (`built_file`), `web/api/reads.py` (`BUILDERS`, `READS`, `FRAGMENTS`, `NEEDS_YOU`, `tab_answer`, `fragment_answer`, `view_reads`, `inbox`, `plan_model`), `web/api/revalidate.py` (`answer`, `etag`), `web/tabs/` (`TABS`, `SUBTABS`, `TabView`, `Reads`, `Fragment`), `web/tabs/findings.py` (`LISTS`, `renders`), `web/tabs/targets.py` (`list_model`, `detail`, `frag_counts`), `web/api/settings.py` (`engagement_routes`), `engagement/briefmarks.py` (`marked`), `engagement/intake.py` (`laid_out`), `web/gates.py` (`pending_gates`), `state/gate_ask.py` (`answers`), `client/src/lib/api.ts` (`read`), `client/src/lib/words.ts` (`word`).

## A route's context

One object, the web context, holds what every route may open, so no route opens a ledger or a configuration of its own accord. It holds the engagements root, the one `harness.yaml` the app reads and writes, the Docker and host-agent clients, and the run manager. The configuration is read again when its file changes, and an edit that does not validate leaves the last good one in force.

A route gets four things from it. An engagement's directory comes through the one directory rule ([`engagement-directory.md`](engagement-directory.md#what-counts-as-an-engagement)), as a 404 when it fails; an archive's name resolves only for a read view that asks for it. The ledger opens read-only, or writable for a route that records events, and never writable for an archive; a ledger that cannot be read, a newer MAGI's among them, answers 409. A response that reads the ledger more than once opens it once, pinned to one version, so that all its parts agree. A command runs with the registry's context, whose audit line is joined to the request's own.

A read of the pod withholds the files of the provided credentials on every engagement. On one that gates secrets it also withholds the files the recorded credentials name. Any other file, a draft, a job's label, an exchange and a stored output are shown as they are, secrets included.

*In the code:* `web/context.py` (`WebContext` with `cfg`, `eng_dir`, `store`, `reading`, `withheld`, `cmd_ctx`, `worded`), `web/pods.py` (`_read`), `web/tabs/findings.py` (`pod_reader`), `web/tabs/activity.py` (`file_model`).

## Streams

A page keeps one change stream open, `/api/stream`, because a browser allows few connections to one origin. The stream carries no data. It names what changed, and the client reads again what depends on it.

It names every engagement whose ledger, pending gates, liveness or settings changed, or whose pod a command begins or ends to make, stop or remove; an edit of `harness.yaml` names them all. With `?engagement=<dir>/<slug>` it also follows that one: each part of its ledger that moved; `ledger` when all of it did, after a rebuild or when another file took its place; `run`, for the run as the run view shows it; and `tick`, sent every few seconds for what has no version, such as the sessions, the pod and its jobs.

An answer built from declared parts carries their names as `reads`, and the client reads it again when the stream names one of them. An answer that declares nothing is read again at any write, or on the tick where its page says so. The first event of a connection names every source, so a page that just connected reads everything again, mostly answered 304. The stream ends after a fixed time, and the browser reconnects.

Two other streams open only while a page shows them: the engagement's live log, and the record of a planner's turn in flight. The log's stream begins with the last lines written, each connection anew, and goes on from the place where they end.

*In the code:* `web/api/stream.py` (`changes`, `engagement_sources`, `log_stream`), `web/logview.py` (`LogReader`), `state/changes.py` (`names`), `web/tabs/` (`Reads.sources`, `LEDGER`, `RUN`, `TICK`), `client/src/lib/shell.ts`, `client/src/lib/engagement.ts` (`follow`, `signals`), `client/src/lib/sse.ts` (`eventSource`).

## The planner's thread

What the thread holds and who answers a message is told in [`operator.md`](operator.md#the-planners-thread). The Planner tab reads and writes it through routes of its own, and shows it as a conversation: the operator's messages on the right, the planner's answers on the left, the newest at the end above the input.

The server returns the thread as lines, the newest thirty at first. What was said comes whole: the operator's messages, the turns that answered them and the turns that put a card to him. So does what is not settled: an ask not decided, a turn in flight and a turn that read an ask still pending. Any other record is a short line, and is read whole when it is opened. Turns that said nothing to the operator are no messages. A run of them between two others is one line that says how many they were and holds the newest thirty; a turn he has open stays open as the run grows. A decided ask says first what the operator allowed, denied or answered, then the question; one that the gate policy decided or that closed undecided says so instead. All that stands between two messages and waits for nobody then folds into one line, which counts it, says from when to when it goes and holds its lines; a command typed in the thread counts as a message, and a line alone is not folded. The read is tagged by the state of the thread's files and of the ledger's pending gates, except while a card's approval runs, since the next read is what ends the card of an approval whose process died.

Each message of the operator's says how it stands (`standing`), and which turn holds it (`turn`). It is `sent` until a turn holds it, then `seen`, `answering` once that turn wrote or looked something up after it, and `answered` as the turn ends, or `unanswered` with the reason (`why`) when the turn was cut or no model answered. One small line under the message says so in words, and that the planner reads it at its next step only while a turn is at work. An answered message has none, since the answer stands under it.

A turn that took a message on its way is also given in `parts`, cut at each message it took: the ids a part answers, its words and its look-ups. A part that answers none is what the turn did before the operator wrote. The page draws each part before the message that the next one answers, so that this earlier work is one quiet line above the message, and the answer stands below it. The thread's file has a turn where it ended; the server puts it before a message that came while it ran and that it did not take. A turn at work that holds no message is one quiet line with a pulse, which says what it is going through and opens onto its words and look-ups so far.

What waits for the operator's decision stands at its place in time and is never folded. A gate that waits is the card above, read from the ledger with the thread, so that one decided elsewhere reads as decided even before a pass settles its posting. While such a card is out of view, a button over the input says so and leads to it, back through earlier lines where they hold it. The view stays where he reads when something arrives, and follows the end only while he is there. `#line-<id>` in the address opens the thread at a record, and the fold and the turn that hold it.

While one question of the planner waits, the input says that it can be answered. What is typed there is a message all the same, which the planner reads and which decides no gate: a gate is decided by a button of its card.

Under an answer one line counts what the turn did and read, by the kind of its directives (`did` of its record), and opens onto the turn's directives, look-ups and records. Over the conversation stands the planner's status ([`sessions.md`](sessions.md#the-planners-session)), a fragment of its own that is drawn as text, never as markup.

The Notes tab holds what the planner keeps beside the conversation. First come its decisions, a line each: its own records in the ledger, newest first, by the kind of what they did, with the target, or a goal by its text, and the start of the reason it wrote, or what was decided where the record holds no reason. A line opens onto all the record holds. "Since you last looked" counts from a position that the browser keeps, so another browser has its own. Under them stand the standing orders, with their withdrawal, and the planner's picture, both folded and drawn as text. The counts of the plan are on the Targets tab.

A card reads as the action it runs: its name and what it does as the registry words them, then the arguments its line shows, each by its name on the form, with the line folded under them. A directive that only the journal holds, under `shadow`, reads the same way; where the planner directs, the thread leaves such directives out.

The record of a planner's turn in flight streams as `tool`, `proposal`, `directive` and `text` events, then `done`, or `error` when the record is gone. Once the turn took a message on its way, a `parts` event gives all its parts at each change, in place of those sent before, and the page reads the thread again when a message was taken or given back. Each connection replays the record from its start.

A message sent is answered at once with its record. While it waits and no turn is at work, the page asks the answer route, which returns when a turn has taken the message, with the reason when none could start, or without either after twenty seconds, and the page then asks again.

An empty message is refused with 400. A message the planner cannot take, because its session is off or its role names no binding, is refused with 409. Approving and dismissing a card have a route each, and an approval sends only the card's identity ([`operator.md`](operator.md#proposals)).

*In the code:* `web/api/console.py` (`thread_routes`, `line_routes`), `web/assistant.py` (`thread_model`, `thread_version`, `_asked`, `record_model`, `proposal_model`, `directive_model`, `send_message`, `answer_waiting`, `follow_message`, `approve_card`, `dismiss_card`), `web/console.py` (`run_typed`), `client/src/lib/assistant.ts`, `client/src/components/magi/GateCard.vue`, `web/tabs/planner.py` (`frag_status`, `frag_picture`, `frag_decisions`), `coordinator/directives.py` (`did`), `client/src/views/assistant/` (`AssistantView.vue`, `NotesView.vue`).

## Actions

The client runs a registry command with one kind of request. An engagement's command is posted to `/api/e/<dir>/<slug>/commands/<command>`, and a command that names no engagement to `/api/commands/<command>`. The body is a JSON object of the arguments, or multipart when one is a file. A gate's card also sends the opening and the ledger it was read in, which bind its decision; a request that names no ledger is no card's, and an `opening` in it is the command's own argument. The registry checks and audits it ([`operator.md`](operator.md#operator-commands)), and the answer is `{ok, message}`, with where to send the operator when the command moves him, or `{ok: false, error}` with the command's status: 409 for a refusal, 428 for a missing confirmation.

One form serves every command, drawn from the registry's record of it: a control for each argument by its type and bounds, and for one that names a thing its candidates, each with its label and why it cannot be taken. The candidates are a read of their own, `/api/e/<dir>/<slug>/actions/<command>`, whose query holds the arguments picked so far, and the form reads it again when one of them changes. A host command's are read from `/api/system/actions/<command>`. An archive answers it with none. The typed line of the Planner tab is completed from the same candidates. An optional field with nothing to choose from is not drawn, and past the first two the optional ones are folded, unless the form holds no other.

A control is drawn from the type of its value alone: a tick for a flag, a pick among the known few, a date and time for a moment, a line for each record of a list or each key of a mapping. The server reads the type into the control once, for a command's argument, an engagement's setting and a key of `harness.yaml` alike, and the client has one component that draws it. Free text is left where the outside world adds values, such as a model's id.

An action is offered at a single kind of place, which the registry works out: the most specific thing its arguments name. A ruling stands on its facet, an answer on its gate's card, the word that turns a past decision round on that decision's line, the end of a session on the session at work, and the rest on the target. A ruling on a goal stands on that goal, and what is the whole engagement's, such as a new goal or a standing order, is on no target. A new command therefore appears where it belongs without a change of the client.

A target's pane shows what it stands at, the cards of the gates that wait, then one row of buttons with the actions possible now. A button opens its form under the row, with what it does, when, and what takes it back, so that the form's own button is the confirmation; one form is open at a time. What is not possible now is one closed line, each action with the registry's reason. Its history, with the steers, starts, decisions and ids, is one closed fold at the end. The panes of a finding, a lead, a dead end, a host and a cleanup item have the same row. A list, the engagement's header and the standing orders of the Notes tab open the form as a sheet.

The Overview draws the same row for each session at work, for each goal and for the engagement whole. The header's Start and Stop run at once with no option, and the button beside them opens their options as a form. What can be done to the pod stands behind one button that says its state.

The System page posts the host commands this way, from the same form, and `/api/system/…` holds only its reads. What a live run refuses is offered under its forced form, which asks for a reason, and the words beside the button say so. A runner update that failed for every component answers 502.

A request thread never waits for ever on Docker or on the host agent. An ordinary Docker call waits 60 seconds, and a call to the agent 15. What takes longer, such as creating a pod, a compose action or a wrapper upgrade, is a job that the agent starts and answers at once; a tool install is the exception and is waited for within its own bound.

Some writes are no commands and have routes of their own: the thread's, the raw editors of `engagement.yaml`, `brief.md` and `harness.yaml`, and the harness settings' forms. Each calls the function that holds its checks. A save that does not validate answers 422 with its problems.

Both settings pages open on what differs from the defaults, then show each value as a row: its title in words with the key under it, its control, a tick that leaves it to its default, and in words where the value comes from. A value travels typed, as the file holds it, and one the operator leaves to its default is removed from the file. An engagement's row also says whether the run uses the value yet.

These saves can be made against a file that has changed since it was read. The `engagement.yaml` editor must send the text it read, and answers 409 when the file no longer matches it. Every save of the harness settings, a section, an entry added or deleted or the whole file, must send the version it was read at, and answers 409 when that is not the file's; saving again, with the version of then, writes over it. The `brief.md` editor is not compared, so the last write wins.

*In the code:* `config/control.py` (`Control`, `parts`, `title`), `web/settings_view.py` (`row`, `differing`), `web/harness_forms.py` (`page`, `typed`), `web/api/commands.py` (`run_request`, `read_input`), `web/api/reads.py` (`actions_model`, `candidates_model`), `web/context.py` (`WebContext.candidates`), `web/ops.py` (`HostReads.system_model`), `web/tabs/__init__.py` (`TabView.actions_on`), `client/src/components/action/` (`TypedControl.vue`), `client/src/components/system/HostAction.vue`, `client/src/components/settings/SettingField.vue`, `client/src/lib/actions.ts`, `web/api/system.py`, `web/api/settings.py`, `web/editors.py` (`save_editor`), `web/harness_settings.py` (`save_section`), `web/urls.py` (`ENGAGEMENT_COMMAND`, `ROOT_COMMAND`, `DOCUMENT_ROUTES`), `exec/dockerapi.py` (`CALL_TIMEOUT`), `agent.py` (`AgentClient`, `CALL_TIMEOUT`, `INSTALL_WAIT`).

## Access

Only `/login`, `/healthz` and `/static` answer without a session. Without one a page redirects to the sign-in page, an API request answers 401 and a socket is closed before it is accepted. The sign-in page takes the shared token `MAGI_WEB_TOKEN`, without which magi-web does not start, and sends the browser on to `next`, which must be a local path.

Failed sign-ins are throttled by source address, and by device for a browser that has signed in before. Five failures are free. Each one after them locks the source out, for two seconds at first and twice as long each time, up to fifteen minutes. A locked source gets a 429 before its token is compared. A right token, or an hour without a failure, clears the count.

A session is a random id made at each sign-in. It ends at sign-out, after two hours without use and after twelve hours in all. The server's file of sessions holds only a hash of each id and a fingerprint of the token, so a changed token ends every session. The session and device cookies are `HttpOnly` and `SameSite=Strict`.

A request that changes state must come from the app's own origin: its `Origin` must name its `Host`, and without an `Origin` its `Referer` must. A socket upgrade that carries an `Origin` is held to the same. A read is not checked. Every response, a refusal included, carries the content security policy and the hardening headers. The compose stack publishes magi-web on `127.0.0.1:8781` alone.

The server builds an engagement's socket paths in one place, and the client its API paths in one. Both quote each part, so text from the ledger or a request stays one path segment.

*In the code:* `web/auth.py` (`PUBLIC`, `same_origin`, `mutation_origin_ok`, `local_path`, `Auth.auth`, `Auth.ws_guard`), `throttle.py`, `web/sessions.py` (`Sessions`, `SessionFile`, `id_digest`), `web/app.py` (`SECURITY_HEADERS`, `run`), `web/urls.py` (`engagement_ws`, `terminal_ws`), `client/src/lib/api.ts` (`engPath`), `compose.yaml`.

## Audit

Every request that changes state and every terminal connect, refused ones included, adds a line to `<engagements root>/.audit.jsonl`. The line holds the client's address and user agent, whether there was a session, the path, the engagement, the submitted fields, the route's notes, the status and the outcome. When the line cannot be written, the failure is logged and the request goes on.

No secret should reach the trail. A field whose name looks like a secret is redacted, and on a command route so is every field the command does not declare plain. The other values pass the secret detector, and one over 200 characters is recorded by its length. A route that posts a document's text records each field by its length alone. A new route of that kind must be added to `DOCUMENT_ROUTES`, or its text is audited like any other field.

The Audit log page lists the trail newest first, filtered by engagement, action and outcome. The actions to pick from are those of the trail, a command's under its label, and the requests no route named stand together by their method. It reads the last 32 MiB of the file and says when there is more. An archive's own `audit.jsonl` is read the same way. How the lines follow an engagement that is archived or deleted is told in [`engagement-directory.md`](engagement-directory.md#archiving-and-deleting).

*In the code:* `web/audit.py` (`AuditMiddleware`, `secret_field`, `redact_form`, `audit_view`), `web/urls.py` (`DOCUMENT_ROUTES`, `posts_document`), `commands/audit.py` (`write`, `read_page`).

## Manual entry

The operator can work by hand in a pod's shell or desktop. Because that can disturb a run, the client warns him first when a run is live on the pod.

Which container a terminal may attach to is decided by exact name. An engagement's pod qualifies only when its name matches `exegol-*` and it is the pod of an engagement under the web's root. No engagement's file can name a runner, magi-core, magi-web or a proxy as its pod. The stack's terminal reaches such a pod or a configured runner, and no other container.

A terminal's socket needs a session and passes the origin check above. When a run is live, a socket that arrives without `?ack=1` is refused before it is accepted. The question is asked at the connect alone: a run that starts later does not close an open shell. A runner's shell never waits for a run.

The desktop is the pod's own noVNC endpoint, which magi-web does not proxy. The link leads to a port on the host's loopback, which the pod publishes, or its gateway where it has one ([`pods.md`](pods.md#behind-a-gateway)). Only the entry in the app can warn about it.

*In the code:* `web/viewmodels.py` (`pod_containers`, `live_pod_runs`), `web/terminal_routes.py` (`ACK_REQUIRED`, `may_open`, `terminal_model`, `desktop_model`, `pod_target`, `stack_target`), `web/api/console.py` (`pod_entry_routes`), `config/containers.py` (`POD_CONTAINER`), `pods/hostsafe.py` (`container_refused`).

## Archive

An archived engagement opens read-only at `/app/e/<dir>/<slug>@<stamp>`, with the tabs its ledger can fill: Targets with the list of hosts alone, Findings, Activity with its events alone, and Intel. A slug never holds an `@`, so an archive's name is never mistaken for a live one.

A read view must ask for an archive by saying so to the context. Every route that writes, runs a command or reaches the pod asks for a live engagement and gets a 404, and the list of commands is empty. The commands that act on an archive are posted as commands of no engagement, with the archive as their argument.

*In the code:* `web/tabs/__init__.py` (`ARCHIVED`), `web/api/reads.py` (`ARCHIVED_FRAGMENTS`), `WebContext.eng_dir`, `layout.engagement_dir`.

## Appearance

The colour schemes are listed once, in `web/themes.json`, which the server, the client and the client's build read. A browser's choice is a cookie, and one with none gets `web.theme` of `harness.yaml`. The client ships no figure for the schemes that can show one: it appears only when its image is among the client's public files at the build.

*In the code:* `themes.pick`, `web/themes.json`, `client/src/lib/theme.ts`.

## The Chain page

Under Intel the Chain page shows how the run got where it is, in two views. Path opens first. Hosts (`?view=hosts`) is offered once footholds stand or stood on more than one host. What is open on either is in the URL, so it can be shared.

**Path** draws the [ways](ledger.md#footholds) from left to right, each to an *end*. The ends are the goals that were met, the newest first, and below them the steps whose accepted finding of high or critical severity is demonstrated. Nobody types an end. A goal is joined to its step through the results its declaration names: by the finding that documents a result or, where none does, as with a flag that was read, by the strongest foothold the run then held on that host, which counts as worked out. A goal met by the operator's word alone stands without a way. Goals that are open, findings that await their review and accepted ones without a demonstration are counted in one line.

A page holds at most 24 steps and 12 ends. Steps that several ways share are drawn once. The middle of a way that does not fit is folded, and the ends that find no room are counted. Accesses that led to no end are drawn where every step fits, and otherwise stand in a list that opens under the picture. While there is no end, the newest accesses with their ways fill the page. The client folds the middle of a way once more where the window is narrower than the picture, and shows it whole on a click.

**Hosts** draws a box for each host on which something is or was held, grouped by network, and an arrow for each pair of hosts of which one led to the other. The network is the smallest that a tunnel or the scope names for the host, else its /24 or /64, or the domain above its name. Each network tells how many of its hosts are held, lost, reached and without a way in, and those without a box are counted under the picture. A host opens with what is still open there and, not counted, what nobody tried.

An arrow is dashed where code worked out where the step started. A small circle marks what only a session says; it goes once a tool showed it or its finding is accepted. A foothold that was lost is pale and says why.

A link that neither view draws is listed under Path by its number: one that was taken back, or one recorded without the things it joins, as in an older engagement. The server decides what is shown and in which order, and the client where it stands. Techniques, titles and accounts are text that a worker or a target wrote and are drawn as text, never as markup. A secret goes by the name it has on the Credentials page.

*In the code:* `state/paths.py` (`paths`, `STEPS_MAX`, `ENDS_MAX`), `web/foothold_map.py` (`path`, `hosts`, `apart`, `left`, `undrawn`), `web/tabs/intel.py` (`frag_hops`, `frag_accesses`, `frag_foothold`, `shown_end`), `client/src/lib/path.ts`, `client/src/lib/hostmap.ts`, `client/src/views/intel/ChainView.vue`.

## The Access page

Under Intel the Access page lists the accounts whose logins the ledger holds, by the strongest right one of them ever gave, and one account opens with the rights it holds, each once with its place, then host by host: by answer, then the target hosts it was not tried on. The `access` lens prints the same reading, with the hosts not tried for an account that got in alone. An account of a domain is one account under each name the directory gives that domain. A host's own account is one on that host alone, and so is an application's at its service; it is named with its host, its realm is written `.`, and no other host is listed as untried for it.

The newest answer of a login counts, and a right that ended stands beside it. A right is marked where a session says more than a tool showed, with what the tool showed, and where a refusal puts it in doubt. The use of a credential has no answer of its own. It is shown until a later login with that credential, or with none named, was answered on that host, whatever the service. What a tool's database alone holds has no time and says so.

The server groups and filters the whole list and sends the first lines of each group, then a page at a time.

*In the code:* `state/access.py` (`tried`, `rights`), `state/views/access.py` (`accounts`, `hosts`), `web/tabs/intel.py` (`_access`, `frag_account`), `client/src/views/intel/AccessView.vue`, `client/src/components/intel/AccountPane.vue`.

*Read next:* [`operator.md`](operator.md), [`host-agent.md`](host-agent.md).
