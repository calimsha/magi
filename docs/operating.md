# Operating MAGI

The operator works in the web UI at <http://127.0.0.1:8781> and with the `magi` command line on the host. This guide
goes by task: starting and steering a run, answering what it asks, and reading what it left. MAGI must be
[installed](install.md). [The overview](overview.md) tells what a run is from start to finish.

## Running an engagement

A run works through **rows**, each one unit of work: a host, a lead on a host, a repository, a range. The harness first
looks at a host with its own tools, or sends a **scout**, a session that maps a target. A **handler** session then works
the row, one stage at a time. Its commands run in the **pod**, the engagement's Exegol container. Every change is
recorded in the **ledger**, `magi.db`. When the engagement's goals are met, or the operator finishes it, the run writes
the documents, has them reviewed and puts them in the engagement directory.

What the run may not decide by itself it asks at a **gate**, a question that waits for the operator.

To create an engagement and start a run, use the web's create page and its **Start** button, or `magi new` and `magi run`
on the host ([Commands](#commands) has examples).

A command finds its engagement with `--eng <owner directory>/<slug>`, or `-d <directory>`, but not both. Without either
it takes `$MAGI_ENGAGEMENT_DIR`, then the current directory. The examples below leave it out. They also write `magi` for
`uv run magi`; after `source .venv/bin/activate` in the checkout, the short form works in that shell.

### The stack

| Command | When |
|---|---|
| `./start.sh` | after a boot |
| `./start.sh --build` | after a code change or a change of the host agent's settings in `.env`, and as the last step of [an update](install.md#updating) |
| `./start.sh --status` | to check the stack |
| `./start.sh --down` | to stop the stack and remove the host agent's unit; volumes and logins stay |

While a run is live `start.sh` refuses to touch the stack ([why](install.md#what-an-update-does-to-a-live-run)).
[install.md](install.md) has the rest: the files and tokens `start.sh` makes, how MAGI is updated and taken back to an
earlier version, and what its messages mean.

### Kind of work, target owner and bug bounty options

Two choices at creation set the rules of the run and its documents, and cannot be changed afterwards. The **kind of
work** (`--work`) says what the run is for and what it delivers. The **target owner** (`--owner`: a client, a bug bounty
program, a lab or your own) says how careful it is: the modes, the gates, the scan rates and whether a new engagement's pod
stands [behind a gateway](engagement-files.md#pods-vpn-and-tools). `magi engagement kinds` lists both, and
[the overview](overview.md#kinds-of-work-target-owners-and-modes) explains them. An external surface on
a lab needs `--mode supervised` or `--mode auto`, since the lab's default mode takes every host as a target.

The kinds and owners are files under `content/`. After an edit, restart magi-web with `docker compose restart magi-web`;
a run that is live takes a change of the `checklists` and `facets` lists at its next pass, and keeps the old text of the
rest.

An engagement can run a role on another model than `harness.yaml` says, by `roles.<role>.binding` and
`roles.<role>.fallback` ([models](models.md#bindings-and-roles)).

A bug bounty has three settings of its own:

| Option of `magi new` | Setting | What it sets |
|---|---|---|
| `--platform` | `deliverable.platform` | the format of the per-finding reports: `generic` (default), `hackerone`, `yeswehack` or `bugcrowd` |
| `--ineligible`, repeatable | `roe.ineligible` | a finding class the programme does not pay for |
| none | `deliverable.min_severity` | the lowest rating that gets its own report, `low` by default |

### The first look at a host

Before a session works a host, the harness runs tools of its own on it. No model takes part and no gate asks.

1. It scans the ports: every TCP port and the 100 most common UDP ports on a flag hunt, the 1,000 most common TCP ports
   on a pentest, an external surface and a bug bounty.
2. On each web port it lists the inputs: a crawl, what the scripts ask for, what the pages ask for when they are loaded
   in the pod's browser and their controls are pressed, a list of common content and the usual paths of an API
   description. All of these requests only read, but for one question to a GraphQL endpoint.
3. It sends up to 200 of those inputs a few test values and notes which answers change.
   [`roe.scan.probe`](engagement-files.md#what-the-harnesss-own-runs-send) says which inputs, and that question too; the
   [endpoints you name](engagement-files.md#endpoints-you-already-know) come first.
4. Once the map holds a domain of the host, it asks each web port for a list of likely names in the `Host` header, and
   `vhosts.tsv` holds those answered in a way of their own. That takes about 100 seconds a domain at 50 requests a
   second and over 8 minutes at 10. A host behind a CDN is not asked.

A red team, a code audit and OSINT have no such steps by default, but for the sweep of a red team's private range
and the scan of its hosts' 1,000 most common ports. A red team gets the others when its `checklists` name
[them](engagement-files.md#the-checklists-a-row-is-held-to).

The row's first session waits until these runs are over, except for the UDP scan and the look for virtual hosts, which go
on beside it. Where that look finds a name answered in a way of its own, a session says which of the names are sites before
the row closes. Several run at once, each at its own
rate, so a target sees more than one scan's rate. Set `roe.rate_limit_rps` for a target that takes less.

`coordinator.log` names each run (`10.0.0.5: the harness runs app-inputs on 443/tcp`). Its tables stay in the pod's
workspace under `recon/`. When a run fails, the session is told why and does that step itself.

When the run holds a test account of the site, a handler logs in and has the crawl and the probe repeated as that
account. A third run then asks the records each account's pages list as the other accounts and as nobody, and its table,
`access.tsv`, says who got another's, or a page below one that refused it. It needs two accounts to compare them with each
other. A credential that nobody approved yet, such as a recovered one, waits at its gate first. A `ctf` run approves it by
itself, and an unattended one (`auto`) denies it unless `roe.auto_approve` names `cred-use`. Where
[`roe.refused`](engagement-files.md#steps-refused-for-good) names `cred-use`, a recovered one is never used and nobody is
asked.

### Leads and the rows of a host

A **lead** is a claim about a target that still owes its proof. On a pentest, an external surface and a bug bounty the
first session of a host goes through the whole target and records leads, and proves none. On a flag hunt it goes
straight for the flags. Each lead of a host gets a row of its own, named `<host>#f-012`, and a session that works that
lead alone. A repository's leads are worked on its own row and on its surfaces. The leads of the planner and your own
get a row too: `magi lead add <row> "<claim>"`.

A lead's row closes as covered once the lead is answered: proved by a finding, shown false, or closed by a dead end. The
host counts as covered when its own row and every lead's row are.

To drop a lead, or to take it up again:

```bash
magi facet rule-out 10.0.0.5#f-012 F-012 "<reason>"
magi facet reopen 10.0.0.5#f-012 F-012 "<reason>"      # then: magi reopen 10.0.0.5#f-012
```

The reason takes 10 to 1,000 characters. The row of a lead that was ruled out closes as `exhausted_transient`, which
counts as unfinished work, unless a session gave it a verdict before. `hold`, `cancel`, `reopen`, `defer` and `close` on
a host also act on the rows of its leads that are open or set aside; on a lead's row they act on it alone.

Up to `budgets.max_handlers_per_host` rows of one host (6) and `budgets.max_concurrent_handlers` in all (8) are worked
at once. The next row is chosen by the kind of its next step: first look and foothold, then leads, then the other steps,
then a deeper look at what the inputs stayed silent to. A flag hunt and a red team take the leads right after the first
look.

A known vulnerability with exploit code is tried on one host of the product first. Proved there, it reopens the hosts
that run the same product and closed before without an answer on it, with 4 more attempts each.
Those you closed or set aside stay closed.

#### Settling a lead without testing the host

While [`roe.depth` is `recon`](engagement-files.md#a-wide-scope-an-inventory-before-testing), no handler works a lead.
You can still have a scout look at the host of one:

```bash
magi lead settle F-003                       # the host the lead names
magi lead settle F-003=www.example.com       # when it names several or none, or to look on another host
```

On the web, open the lead on the Findings page and press **Settle its host…**. One scout then looks at that host and
settles every open lead on it. The host does not become a target and is not scanned. Each lead ends as a finding, as a
dead end, or with what it waits for: the client's answer, a request `recon` does not send, an access the run does not
hold, a port that is not open, a host the scope does not hold, or the end of a block. A lead the scout left open can be
picked again. The command is refused for a host that is closed, excluded, already a target or not in the inventory, and
for a lead of a repository or of another engagement. The answer says which.

The Findings page lists the leads by how they stand. The Targets page lists the hosts under **Hosts you picked**.

### What a model session holds

A session sends everything it holds again on every call, so a long session grows expensive. These settings bound it.
They are set in `harness.yaml` for a role, or on the Settings page under the role:

| Setting | What it does | Default |
|---|---|---|
| `context_retire_tokens` | the size at which a session hands back and a fresh one goes on from the ledger; it can only lower the default | 40% of the model's window, less for a small one |
| `context_keep_results`, `context_evict_every` | keep the newest results whole and, every so many model calls, replace the older ones that can be read again by one line saying where | 10 and 20 for the planner; 0 and 0, which is off, for every other role |
| `turn_timeout_seconds` | how long a session may send nothing at all before it is asked to hand back | 1800 |

The two settings of the second line work only together: 0 for either one turns the replacing off, the planner's too.
`harness.default.yaml` shows 10 and 20 for the handler. Each replacement makes the provider read the newer part of the
session afresh, so a small `context_evict_every` can cost more than it saves. `uv run magi state usage --by-role` shows
what each role sent and what came from the provider's cache. If the settings have no effect, the runner's image is older
than they are: rebuild it with `docker compose up -d --build runner-pi` while no run is live.

### Limits that hold for every engagement

These keys of `harness.yaml` are rarely changed. The Settings page has a field for each:

| Setting | What it does | Default |
|---|---|---|
| `exec.soft_limit_seconds` | past this, a worker's command goes on as a job and the session works on | 45 |
| `coordinator.wrapup_timeout_seconds` | how long a session has for the turn that hands its work back | 300 |
| `coordinator.magi_idle_cancel_seconds` | a turn that calls none of MAGI's tools for this long is ended; 0 never ends one | 300 |
| `coordinator.pipeline_quiet_seconds`, `pipeline_wall_seconds` | end a scan of the harness that writes nothing for this long, and any scan this long after it started; 0 for never | 10800, 43200 |
| `coordinator.listener_ports` | the ports a worker's listener is given, by purpose: `http`, `shell` and `c2` | 8000, 8080, 8443, 8888; 443, 8443, 9443, 2087; 443, 8443, 2083 |
| `pods.wrapper_timeout_seconds`, `pods.ready_timeout_seconds` | how long the creation of a pod may take, and how long a new pod has to become ready | 900, 600 |
| `pods.wrapper_default_args` | arguments of the Exegol wrapper for every new pod, of the same kinds as [`pod.wrapper_args`](engagement-files.md#pods-vpn-and-tools) | none |
| `pods.incidental_hosts` | callback services that any command may name and that are never a target | those of interactsh and Burp Collaborator |
| `pods.egress_profiles`, `pods.egress_extras` | the hosts of tooling that the commands may reach, by target owner: a profile names sets, and the extras hold the hosts of each | package mirrors and registries; for a client and a program public sources of names too |
| `pods.advisory_hosts`, `pods.advisory_read_hosts` | the sites of advisories and exploit code that a `cve` helper's commands reach, and the vendors' sites it only reads | the usual ones, listed on the Settings page |

Several `cve` helpers at once soon spend what NVD answers without a key, 5 requests in 30 seconds. With a key it answers
50. [Ask for one](https://nvd.nist.gov/developers/request-an-api-key), which is free, set it as `MAGI_NVD_KEY` in `.env`
and run `./start.sh` while no run is live.

### The planner's session

The **planner** reads what the run records and says what should come next: which row, which stage, which lead. It never
runs a command on a target. It is one long session per engagement. A hand-back, a scout's landing, a finding, a stalled
row or a message of yours wakes it, and it answers with **directives**, which the coordinator checks and applies.

It runs when `harness.yaml` gives the role `planner` a binding. `coordinator.planner_session` changes that for every
run:

| Value | What the planner does |
|---|---|
| `direct` (default with a binding) | its directives take effect |
| `shadow` | its directives are checked and written to the journal, and change nothing |
| `off` | no session; the runs go by their default stages |

`magi run --no-planner` starts one run without it. Without a planner nobody reads the brief's bans against the harness's
scans, so outside `ctf` the start [asks you](engagement-files.md#bans-in-words-and-the-scans) before they run. Nothing
else waits for one: a lead's row starts on its lead, and a hand-back's own next stage runs. A code audit loses the most,
because the audit surfaces for its business modules are the planner's to open; you can open one with
`/open-surface <repository> <slug> <reason>`.

#### What it may do

`coordinator.planner_directs` lists the directives that take effect. Name fewer to limit the planner. The last three of
the table are off until you add them:

| Directive | What it does |
|---|---|
| `queue`, `rank` | order the rows that wait for a session, and the open questions of a row |
| `stage` | keeps, amends or replaces the next stage of a row |
| `lead` | opens a lead, 20 a host at most |
| `rule` | accepts or refuses a "does not apply" of a session, or rules a question of a row in or out |
| `condition`, `meets` | say what would reopen a dead end, and that it has happened |
| `steer` | gives the sessions of one row an instruction |
| `order` | records a standing order that binds its own directing and the rows it names |
| `goal`, `goal_met` | propose a goal from something the run found, three open at most, or withdraw one, and declare a result goal met |
| `goal_records` | name, at the end of a recon, the records that answer each goal and the leads worth a look |
| `ask` | asks you one question, in the conversation and in Needs you |
| `interrupt`, `wrap_up` | stop the running turn of a handler to steer it, or to have it hand back |
| `open_surface` | opens an audit surface on a repository |
| `promote` | asks that hosts of the inventory become targets |
| `retire` | ends a running handler session at once; what it had not recorded is lost |

In `supervised` mode what changes the plan of a row or stops a session is a **card** under the planner's answer: it runs
only when you approve it. That holds for `stage` (unless it keeps the stage), `open_surface`, `order`, `promote`,
`interrupt`, `wrap_up` and `retire`. A row whose stage is on a card waits for your answer; the others go on.

#### Your word over the planner's

Your commands stand above its directives. Type them in the web's console with a slash, or on the host as `magi …`:

| Command | What it does |
|---|---|
| `/stage <row> <objective> --stop <stop condition>` | sets the next stage of a row, which the planner cannot replace; `--amend` adds a note to the one queued |
| `/stage-clear <row>` | drops the stage you or the planner set |
| `/steer <row> <text>` | gives a row's sessions an instruction |
| `/facet accept <row>`, `/facet refuse <row> <facet> <note>` | answers a "does not apply" |
| `/facet rule-out <row> <facet> <reason>`, `/facet reopen …` | rules a question out, or takes it up again |
| `/facet reopen-ruled <row>` | reopens all the planner ruled out on the row |
| `/facet rank-clear` | drops the order the planner gave the open questions, on every row |
| `/order <text>`, `/order-withdraw <id>` | records or lifts a standing order |
| `/picture-render` | writes the standing orders and what the planner wrote down for itself to `planner-internal.md` in the engagement directory; it is for you and no deliverable |
| `/picture-reset` | has the planner start from the ledger again, without what it wrote down for itself and with no status for you until it writes one |
| `/lead add <row> <claim>` | opens a lead of yours; `--name="<a few words>"` is what the lists call it |

A row whose questions are all ruled out stays open until you close it: `/close <row> clean "<reason>"` when it was
tested, `exhausted_budget` or `exhausted_transient` when it was not finished, and `finding` when an accepted finding is
linked to it.

Turning the session to `off` or `shadow` ends the steers and the stops that nothing acted on yet. Leads, surfaces and
rulings stay. So does a stage, unless a hand-back had named one of its own before: that one is next again.

#### Talking to it

The Planner page is a conversation. Over it the planner says how far the run is and what comes next, and **Details** says
why and what holds it up. Write a message and the planner answers it: at its next step where a turn is at work, else in
a turn of its own, ahead of the run's own records. While a run is live the answer may direct it. With no run it answers
all the same, and keeps what it would direct for the next run. It may also propose commands as cards, which run only when
you approve them. A line that opens with `/` runs as a command at once. With the session `off` no message is answered.

A turn that your message opens has its own budget: 12 tool calls, however many messages wait, and no cap on the spend.
The turns of the run itself count in the run's cost ceiling, also when one reads a message of yours on its way, and take
24 tool calls at most, unless `roles.planner.max_tool_calls` says otherwise. The first message such a turn reads leaves
it 12 calls at least. `queue` and `stage` are not counted. Either kind ends after 600 seconds.

Under each answer a line says what the planner did for it, such as "Changed 2 plans", and opens onto all it directed, what
was refused and what it read. What happened between two messages is one line, such as "18:00–18:33 The planner worked 29
times, you decided 4 questions", and opens onto the turns the run woke, the questions with your answer first, and the
changes of the standing orders.

While the session is on, the gates that wait for you are posted there too, and you answer them on the spot, as in Needs
you. A button over the input leads to one that is out of view. A question of the planner takes **Yes**, **No** or a line
of your own on its card. What you write in the input below is a message: the planner reads it and may put your answer on
a card for you to approve, but the message itself decides no gate.

On `direct`, with `steer` allowed, the planner answers a handler's question as well, up to three a session.

#### How often it runs, and what a refusal does

When the planner sets stages, a row whose session handed back without naming its next stage waits for the planner's
turn, 300 seconds at most. A stage the session named starts at once, and
the planner steers it if it thinks otherwise. In `supervised` mode a named stage waits too, and in any mode a row
waits while a card with a stage for it is open. The other rows go on.

While sessions are at work, the planner lets ten seconds pass after a turn before it reads what can wait: a gate that is
yours, a new access or foothold, the hand-back of a row that goes on by itself. One turn then reads all that came. Your messages, a
handler's question, a stalled or held row and a row that waits for the planner are read at once.

Some models refuse a planner's prompt because it reads like an attack. A refusal is never argued with: the turn goes to
the next binding of the chain, the refusing one is asked again on the fifth turn after
with the others of its model family, and after two refusals in a run no more. Lead the chain with a model that answers.

### When a run can start nothing

A run at a **standstill** has no row left to start and has not met its goals. With the planner on `direct`, the planner
gets one turn to find work. Then the run asks you in Needs you, naming the unmet goals and what holds each row. A run
that waits for the operator waits there; one in `auto` or started with `--no-wait` ends `paused`.

| Answer | What it does |
|---|---|
| `finish` | closes the engagement as it stands, and writes the documents |
| `stop` | stops a live run |
| `go on` | lets the run go on, once you have given it something to do |

On the host: `magi answer coordinator finish --yes`, and `go-on` for the third. You need not answer at all when you act:
reopening or steering a row, answering its question, or adding, reopening, withdrawing or declaring a goal met lets a
waiting run go on by itself.

Two other ends look alike. A run whose rows all wait for a test account, or for a gate of another row, ends `paused`.
The recon of a wide scope that leaves hosts to promote or a scan without a result ends at [Recon
complete](#an-inventory-before-testing).

### Commands

The web and the `magi` command line share one set of engagement commands. In the web's console, or in the planner's
thread, type them with a slash (`/hold 10.10.11.5`); on the host, as `uv run magi hold 10.10.11.5`. A target's pane on
the web lists every command about that target under **What you can do**, each with a form where it asks for more, and why
it is not possible now where it is not.

Creating an engagement:

```bash
magi new box1 --work flag-hunt --owner lab --scope "host 10.10.11.5" --up      # --up also creates the pod
magi new prog --work bug-bounty --owner program --scope "*.example.com" \
  --platform hackerone --ineligible "self-XSS" --ineligible "missing security headers"
magi new app --work code-audit --owner client --scope "repo github.com/org/app@v2.4.1"   # without @: the default branch
```

Running it:

| Command | What it does |
|---|---|
| `magi start`, `magi run` | starts a run in the background, or in the terminal |
| `magi status` | the phase and goals, the sessions, the usage, what your last commands came to, and what waits for you |
| `magi stop` | no new session starts; those at work are asked to hand back and cut after 300 seconds. `--now --yes` cuts them at once. The next run goes on |
| `magi finish [<note>] --yes` | ends the engagement as it stands: the run, and every later one, closes out. `magi finish-withdraw "<reason>"` takes it back |

Answering it:

| Command | What it does |
|---|---|
| `magi gates` | what waits for a decision |
| `magi approve <target> [<note>]`, `magi deny …` | decides a gate; `--step` names one of several. `--opening <n>` changes a decision already taken, where its gate allows it |
| `magi answer <target> <option> [<text>]` | answers an ask, a gate that offers named options; a wrong option lists them |

Its [goals](engagement-files.md#goals), 12 at most that are not withdrawn:

| Command | What it does |
|---|---|
| `magi goal confirm` | puts the goals that wait for your word in force; `--id <id>` takes one of them. `magi status` shows them, each that the planner stated from a find with its record |
| `magi goal add "<sentence>"` | states a goal of yours, in force at once. It is a result, about the targets `--row <target>` names if any; `--kind coverage` makes it the one that every target is covered |
| `magi goal edit <id> "<sentence>"` | words a goal anew; the planner changes it no more |
| `magi goal withdraw <id> "<reason>" --yes` | takes a goal out of force: the run works toward it no more, and can end without it |
| `magi goal reopen <id> "<reason>"` | puts a goal you withdrew or declared met back in force. After `magi finish`, nothing starts for it until `magi finish-withdraw` |
| `magi goal met <id> "<what shows it>" --yes` | declares a result reached |

Steering it:

| Command | What it does |
|---|---|
| `magi steer <target> "<instruction>"` | reaches the target's session at its next tool result, or its next session. `--interrupt` stops the running turn for it |
| `magi hold <target>`, `magi reopen <target>` | stops the session of a target and starts no other; its jobs in the pod go on. Reopen takes it up again, and works a finished target once more |
| `magi cancel <target> --yes` | ends its session and what it runs in the pod, and holds the target; the harness's own scans go on, and so does a tunnel that other targets are worked through. With the tunnel's id in place of the target, such as `su-1`, it ends that tunnel for good |
| `magi defer <target>` | sets a target aside |
| `magi prioritise <target>`, `magi prioritise-clear <target>` | works it before the others, or takes that back; a target whose work a model refused stays last |
| `magi close <target> <verdict> "<reason>"` | closes a target whose questions are all ruled out; the verdict is `finding`, `clean`, `exhausted_budget` or `exhausted_transient` |
| `magi budget <target> <n>` | gives the session at work on a target n more tool calls |
| `magi handback <target> [<note>]` | ends the running turn of a handler and has it report what it has; the note says what the report should cover |
| `magi retire <target>` | ends a handler's session at once, and a fresh one goes on with the same work from what is recorded; what the old one had not recorded is lost |
| `magi cleanup waive "<why>" [--id <id>] --yes` | gives up on removing objects the run left; without an id, all of them |
| `magi finding rate`, `magi finding send-back` | changes the severity of an accepted finding, or sends it [back to its author](#your-word-on-an-accepted-finding) |

A steer is refused on a range or a list whose targets come from an inventory: give a standing order to its rows with
`magi order "<text>" --rows <row>`, or a lead with `magi lead add`.

Changing it:

| Command | What it does |
|---|---|
| `magi set <key> <value>`, `magi reset <key>` | changes a setting, or returns it to its default; `magi config show --eng <engagement>` lists them |
| `magi scope` | edits the scope: `list` for the rules you gave and the questions about hosts, `add`, `remove`, `import` for [a list of hosts](engagement-files.md#a-list-of-hosts), `expand` for [an autonomous system](engagement-files.md#an-autonomous-system-in-scope) |
| `magi inventory` | `show` and `promote` for the hosts of [an inventory](#an-inventory-before-testing) |
| `magi cred add <user>:<password>` | gives the run an account; another kind of secret has its type before it, as in `"token admin:<token>"` |
| `magi cred remove <user> --yes` | takes a provided credential out of `engagement.yaml` and deletes its secret file. The ledger keeps what earlier runs recorded of it, and a pod that exists keeps its copy until it is made anew |
| `magi pod` | `up`, `down`, `remove`, `status`, `shell`, `vpn` |
| `magi note` | writes an entry of yours into the journal |
| `magi archive`, `magi restore`, `magi delete` | puts an engagement away, brings it back, or removes it for good |

The host itself:

| Command | What it does |
|---|---|
| `magi runtime live`, `check`, `versions`, `cooldowns` | what is going on: the live runs, whether each runner is up and signed in, the versions it holds, and the models that rest |
| `magi runtime update <part> --yes` | installs the latest release of a runner's program |
| `magi runtime restart <runner> --yes` | restarts the runner's container, `pi` as shipped; the sessions open in it end |
| `magi runtime stop <runner> --yes` | stops that container and with it every session open in it: no session of any run starts until `magi runtime start <runner> --yes` |
| `magi runtime end-cooldown <name>` | ends the pause of a provider, its models' included, or of one model, as `magi runtime cooldowns` names it |
| `magi conform start` | tests every binding in the background; [models](models.md#the-first-run) says when one that failed is passed over, and `magi conform ack` has that at once |
| `magi stack build --yes`, `magi stack pull --yes` | builds MAGI's own images anew, or downloads those of others; what runs keeps its old image until `magi stack up` |
| `magi stack up --yes` | replaces the containers whose image or settings changed; a run ends with the container of magi-core |
| `magi stack restart --yes` | restarts the containers, and every run and session in them ends |
| `magi wrapper upgrade --yes` | upgrades the Exegol wrapper |
| `magi config` | shows and edits `harness.yaml` |

The `stack` commands take the names of single services, or none for all. They and `wrapper upgrade` go through the host
agent, so `MAGI_AGENT_TOKEN` must be in the shell's environment. After a code change `./start.sh --build` does it all.

What would cut a live run short is refused while one goes: `magi pod down`, `magi stack up` and `restart`,
`magi runtime update`, `restart` and `stop`, and `magi conform start`. The three of a runner are also refused while a
session is open in it. Stop the run first. To go past the refusal, use the form with an exclamation mark and give a
reason, which the audit log keeps: `magi pod down! "<reason>"`, `magi runtime restart! pi --reason "<reason>" --yes`.

**Adding a target while a run is live.** `magi scope add in <entry>` gives it a row at the run's next pass, and the run
works it even when every other row is finished. Under an inventory it waits for its promotion. A name that already
belongs to a host at work stays with that host until `magi scope promote` makes it a target. Once close-out has begun,
the next run takes it.

**An Active Directory domain.** MAGI recognises the domain of a host in scope by itself. Declare it when other machines
of it may be contacted ([how](engagement-files.md#an-active-directory-domain-in-scope)). If you declared it as a web
domain by mistake:

```bash
magi scope remove in domain:corp.lab --yes
magi scope add in corp.lab --kind ad_domain
magi defer corp.lab                                  # the target the old entry had made
```

A full BloodHound collection, which asks every computer of the domain, asks at a `noise` gate: a `ctf` run approves it
by itself, and an unattended one denies it unless `roe.auto_approve` names `noise`. One that asks the domain controller
alone (`-c DCOnly`) does not.

### The brief

Write the brief as prose in `brief.md`. At the start of a run the planner reads what is new in it and copies the scope,
the limits and the credentials into `engagement.yaml`. MAGI never changes `brief.md`.

Once the planner has read it, no other session reads the brief itself. What concerns the others reaches them in the brief's
own words:

- how to behave ("do not read personal data beyond the proof") and what helps on a host ("the admin page is on port 8443")
  become standing orders of yours, marked as the brief's. Withdraw one with `/order-withdraw <id>`: it does not come back.
  When you change the sentence or comment it out, the next run start ends its order, and the journal says so. The same
  holds for a heading, or the line that opens a list, which the order repeats or which names its host; any other heading
  you can reword. An order holds for one host alone only where its sentence or such a line over it names the host, so
  write what concerns one host under a heading with its name;
- whose system it is, how findings are rated and what the report has to be go to
  [`roe.about`, `roe.rating` and `roe.delivery`](engagement-files.md#rules-in-words).

Write one sentence for each of these. What fits none of them only the planner knows, and a handler can ask it.

Without an answer from the planner, with one that brings nothing of the brief, or with `--no-planner`, every session
gets the brief itself until a run reads it, each provided secret replaced by a reference. Any other secret of the brief
reaches it as you wrote it: add it with `cred add`.

A value is copied only when the brief writes it out. So write limits the way the file holds them:
`5 requests per second`, `2026-11-02 08:00 UTC`, a technique by the name it should go by.

A ban on a kind of scan ("no automated scanners", "tell no third party about us") holds for the scans MAGI starts by itself
too. The planner reads it against them [before the first one starts](engagement-files.md#bans-in-words-and-the-scans).

What the planner read differently waits in Needs you before anything starts, under **Check what was read from the
brief**:

- `go on` keeps what the ask shows as recorded, such as a technique recorded in the words of the brief. A prohibition no
  sentence of the brief matches is kept as the planner wrote it. A permission no sentence matches is left out, and so is
  any other value the brief does not hold;
- `stop` stops the run, so that you can correct the brief or the file.

A sentence for the sessions or the report that the planner misquoted waits for nobody: the run goes on without it, and the
journal names it.

Once a run has read the brief, look at **Settings › Files**. **Where the brief went** lists it sentence by sentence,
each with the setting or the standing order it became, and says first how many sentences the planner alone reads. The
run's journal says it too. Go through those: background may stay with the planner, but what a worker has to keep to must
not. Give it a setting, or a standing order with `magi order`. A setting's name leads to that setting, and what you
changed or took back since is marked so. Beside each stands whether MAGI holds every command to it, or only the model that
reads it keeps to it. A sentence that, as the planner read it, only names a target, an account, a goal or an endpoint shows
which, and is counted apart. Look through these as well: no session is given such a sentence, so one that also asks for
something, as "api.example.com: no scans in business hours" does, needs a setting or an order. The buttons above the list
show either group. After you edit `brief.md` the marks are gone until the next start has read it.

Put a value that was left out in force yourself, such as `magi set roe.rate_limit_rps 5`. A rate, a window or a blackout
that `engagement.yaml` already holds is never replaced.

Outside `ctf` the goals wait for you too: `magi approve coordinator` confirms them, `magi deny coordinator` stops the
run. Beside the results your brief asks for may stand that [every target is tested](engagement-files.md#goals): withdraw
that goal first if the run is to end at the results. When a goal of yours is already in force there is no such question,
and you confirm the others with `magi goal confirm`.

### Another cut of the report

A pentest, an external surface and a red team end with an executive summary, a report and a ledger document that hold
every accepted finding. You can render them again under another rule, before the close-out too:

```bash
magi report render --min-severity high                        # high and critical only
magi report render --min-grade effect                         # demonstrated findings only
magi report render --audience internal --group instance       # the internal document, one entry per occurrence
```

Each cut goes into `renders/` under a name that says its rule, such as `renders/report-high-effect.md`. The documents of
the close-out stay as they are. Each cut numbers its findings from `V-01`, so a number has a meaning only inside its
cut; the internal document of the same rule gives the record behind each. The **Report** part of the Findings page lists
the cuts as other versions of the report, and has the command as a form. A cut for the client that quotes the password or
key of a credential of the engagement is not written, and the answer names the credential. While the pod is down, the
answer names the credentials it could not compare the cut with: read the cut for those.

The report has a section on the rules of engagement, which MAGI writes from its records. It says what was refused, asked
and counted under each rule, and lists the bans of `roe.prohibited` as given in words alone. Standing orders are not in it.
It never says that a rule was kept, so do not read it as a statement that all were. Read it before the report goes out: it
quotes your bans, and the sentences you gave with the steps always refused, as they are written. A code audit's report,
an OSINT dossier, a flag hunt's write-up and a bug bounty's reports are written by a session and have no such section;
`magi report render` gives it for them too, in `renders/report.md`.

A client's document holds no name that means something only inside the engagement: an id such as `F-012`, an `evidence/`
path, the engagement's own name when it has a hyphen. In a command an `evidence/` path is cut to the name of the file. A
command or a precondition that still holds one is left out, and the reply says where. A title, an observed sentence, an
asset, a fix site or an entry of the scope that holds one refuses the whole document, and the command names it. Render a
cut without that finding, or take the wording from the internal document by hand.

### Close-out, a document at a time

Close-out writes and reviews the documents side by side. The heartbeat and the Activity page name each session by its
document: `reporter:<document>`, `reviewer:deliverable:<document>`, and `reporter:report-text` for the text of the
documents rendered from the ledger. `magi cancel <name> --yes` stops one. A document whose review was cancelled is
delivered with a banner that says it is unreviewed.

Four documents at most are at work at once. `coordinator.inline_wall_seconds` bounds the time of one session: 1800
seconds for a reporter, and 900 for a reviewer of drafts or documents.

A reviewer must be of another model family than the author, unless `coordinator.reviewer_exclude_author_family` is
`false`. When none is available you are asked about that document, so a set written by one model asks once per document.

### The documents a third party reads

A bug bounty's reports, a code audit's `report.md` and an OSINT `dossier.md` leave the engagement as the reporter wrote
them. They too hold no internal name. Your own documents, such as `analysis.md`, keep the ids and the evidence paths:

| Kind of work | What you deliver | Where the rest is |
|---|---|---|
| bug bounty | one report per finding rated `deliverable.min_severity` or higher | `deliverables/index.md`: the id of each report, the evidence file to upload for each attachment, and the findings without a report |
| code audit | `report.md` with the `attachments/` directory beside it | `ledger.md`: the record behind each `V-01` |
| OSINT | `dossier.md` | `analysis.md` |

Before you deliver, read the debrief's word on each document, and look at its first lines for a banner:

| What you see | What it means |
|---|---|
| `UNREVIEWED DRAFT` | no review judged it, or its findings are numbered otherwise since; the banner says which |
| `NOT ACCEPTED` | its last review sent it back, or the reporter left out text it needs; the banner says which. Check it, then remove the banner |
| `ACCEPTED, NOT CURRENT` | this is the text the review accepted; the ledger has changed since |
| `NOT CURRENT` | the severity or the acceptance of a finding changed after this was written, by your word most often; the next close-out writes it again |
| `not promoted` or `refused`, in the debrief | the pod did not give the text, or it holds a secret or an internal name; the debrief says which. Any copy in the directory is an older one |
| `not written`, in the debrief | the reporter ended without writing it, or the ledger holds nothing for it. Where a name was refused, the debrief gives it |

A code audit's debrief also counts the files that `report.md` cites and `attachments/` lacks. A file is copied when it
is readable text of the evidence directory, of at most 16 MiB, and holds no value of a known credential; on a client's
or a program's engagement, also nothing that looks like a secret. Send the others by hand after a look.

A close-out for a client ends with a line that names the credentials it could not search the documents for: a password of
a few letters, an ordinary word, or one whose file is gone. Read the documents for those before you send them.

A word of the target that reads like an internal name, such as `F-16`, is refused like one; the reporter writes `F 16`.
Do not name an engagement exactly as the client writes its product: `acme-portal-audit` instead of `acme-portal`.

### Your word on an accepted finding

A reviewer's accept is not the last word. While a run works, or after it ended, you can give an accepted finding another
severity, or send it back:

```bash
magi finding rate F-012 critical "the admin panel gives the domain, not one host"      # an instance too: F-012.2
magi finding send-back F-012 "show that the token still works after a logout"
```

The page of an accepted finding has both as buttons. Each takes a reason of at most 260 characters.

Your severity holds for the text that was accepted: neither a second review nor a repeated one changes it. Only a new
version of the draft is rated afresh, by its own review. The file under `findings/` states the new severity at once,
though a severity the author wrote into the text stays there. Where the engagement asks for a checked proof from some
severity up (`roe.proof_floor`), so does yours.

A finding sent back is accepted no more. A session of its target works the draft again with your note, when its turn
comes among the target's stages. With no run live, or one that is already closing out, that is in the next run. On a
target that is held, or whose last session you cancelled after it was finished, nothing starts until you `magi reopen`
it; the command says so. A reviewer then judges the new text. You can send a finding back however often its reviewers
did, but each time counts as one of their rounds, so the next reviewer may have to decide.
Only a finding itself goes back; an instance or an entry point is held or detached by its review.

Documents of a close-out that exist already open with a `NOT CURRENT` banner from then on, and the command names them.
What a close-out at work writes on the older state gets the banner too. The next close-out writes them again: `magi run`
on a finished engagement does. A cut under `renders/` is yours to render again.

### Leads from another engagement

A retest or a new round can start from what an earlier engagement found:

```bash
magi findings import labs/box1 --eng labs/box1-retest --yes      # an archived one: labs/box1@<stamp>
```

Each accepted finding comes in as a [lead](#leads-and-the-rows-of-a-host): its title, severity, root cause, fix site,
asset and preconditions, and where it comes from. Evidence, drafts and proofs stay behind. It becomes a finding only
when a session of this engagement proves it again.

Declare the scope first: a finding whose asset is no target here is not imported. One is also left out when it names
neither a root cause nor a fix site, when this engagement already records that place, or when it seems to hold a secret
or names an evidence file or a credential. The reply names those, and the leads whose target is set aside and needs
`magi reopen`.

The Findings page lists the leads by how they stand: yours to settle, owed by a target, with a scout or in review, the
client's to answer, part of a finding, or not holding or left. **Import findings** stands above that list, with the
engagements to choose from.

### A dead end that waits on a condition

A session that gives up on a route may say what would reopen it, such as a signing key it could not get. Such a dead end
is listed as closed *unless* that comes. Beside each condition stands what it waits for: an access the run can use, an
open port, a host in scope, or somebody's judgement. The report asks the client only what the session marked as his to
judge.

An access, a port and a host in scope MAGI sees by itself. The route opens again right after the record that shows it, such
as a login that worked on another host, and the dead end's page names that record. A judgement is recorded by the session
or the planner that sees it met. You can record any condition as met yourself:

```bash
magi met DE-4 1 --finding F-012                              # condition 1 of DE-4 is met by this finding
magi met DE-4 1 --fact signing-key --on app.example.com      # or by a fact the map holds
magi met DE-4 1 --cred evidence/deploy.token                 # or by a credential the ledger holds, by its reference
```

The route is then open again, and its row is worked once more if it had closed by itself. A row you set aside or hold
stays as it is until `magi reopen`, and so does a repository cut into audit surfaces: reopen the surface. To keep a
finished row closed whatever comes, `magi defer` it. To lift a dead end by hand, `magi deadend DE-4 "<reason>"`.
The dead end's page under **Findings** has both as buttons, with its conditions to choose from.

### The checks at a run start

Before any worker starts, the run checks what its pod can reach: the route to each host, network, domain and URL of the
scope, 32 at most, the address the pod leaves from, and the test accounts each host has. The journal holds what it saw.
A target that cannot be reached yet gets its workers all the same. OSINT, which contacts nothing, has no such check.

On a client's or a program's remote target, one line of the log and the journal says that no gateway stands before the pod
and how to set one up, where `engagement.yaml` does not name `pod.gateway`. Nothing waits for it, and `magi set pod.gateway off`
ends it.

These failures are put to you at one gate, and nothing starts until you answer:

- the pod's gateway, where `pod.gateway` is set, does not carry the pod's traffic as the settings ask; the question says
  what helps;
- the side container, where what was taken from a target is run, is missing or not cut off from the network.
  `magi pod up` makes it, while the pod runs too. On the web, press **Pod down** and then **Pod up**;
- an account did not log in, or its login form gave no answer or is out of scope. Accounts are logged in only when
  [`roe.login_check`](engagement-files.md#checks-at-a-run-start) is set;
- [`roe.egress_allow`](engagement-files.md#checks-at-a-run-start) is set, and the pod leaves from an address it does not
  list;
- the pod could not be asked for its routes.

**go on** (`magi approve coordinator`) starts the run as things are. **stop** (`magi deny coordinator`) ends it. An
approval also holds for later starts while the same checks fail. After a denial, or when something new fails, the next
start asks again.

An account that did not log in is not used, even after an approval, until a later check logs it in or no check covers it
any more. [Test accounts](engagement-files.md#test-accounts-and-login-only-hosts) tells of one given while the run goes.
Each run start logs the accounts in once more, so many restarts can lock an account whose form counts attempts. Under
[a limit on logins](engagement-files.md#how-often-an-account-may-be-logged-in-to) an account that has none left is not logged
in, and the journal says so.

When the journal says a host has too few accounts, its rows wait for one another. Provide more, or set a wider
[`sharing`](engagement-files.md#test-accounts-and-login-only-hosts) if the application allows it.

### One target alone

To try one target without starting the rest of the engagement:

```bash
magi run --row 10.10.11.5 --stage "Test the backup share for writable paths --stop every path tried"
```

The run starts that target's work and nothing else: no other target, no planner, no review and no documents. The checks
of a run start, and what they ask, come first as in any run. A host's name covers the rows of its leads too. Without
`--stage` the target goes on with whatever is next for it.

What comes before the stage still comes first: a host's first look, the scout of a repository or a range and, but for a
flag hunt and a red team, the records the target owes. One handler session starts unless `--max-spawns` says otherwise;
`--max-spawns 0` runs the first look or the scout alone.

A new engagement has no rows before its first run, so `--stage` is refused there. Run
`magi run --row <target> --max-spawns 0` first. The stage is refused too on a finished row (reopen it), on a repository
cut into surfaces and a range (name one of its hosts), and on a row whose session is running.

To try another model, set it for the run and set it back afterwards:

```bash
magi set roles.handler.binding <binding>
magi run --row 10.10.11.5
magi reset roles.handler.binding        # or set the engagement's former value again, if it had one
```

The run ends `paused`, and its last lines say why the target starts nothing more; it exits 0 when the last session
handed back. A denied check of the run start or your own stop ends it `stopped`. When the session stopped at a gate,
answer it and run again without `--stage`. The review of what it drafted is left to the next ordinary run. While another
run is live the command is refused: use `magi stage` and `magi prioritise` there.

### What the first stage of a row is told

A row's first stage has a default objective, used where neither you nor the planner set a stage and the row is no lead's
and no audit surface. `coordinator.default_objectives` in `harness.yaml` sets it for every engagement, by what the row
is: `host`, `component` for a repository, `subject` for OSINT. An entry holds an `objective`, a `stop` condition, a
`skill` and its `refs`; `objective_after_scout` and `stop_after_scout` apply once a scout has mapped the row.

| Entry | Where it is not set |
|---|---|
| `host` | the kind of work's own `first_stage` in `content/work/<kind>.yaml`; a red team has none and takes MAGI's built-in one |
| `component`, `subject` | `harness.default.yaml` sets both; without them the stage is told to map the target and record what it sees |
| `domain`, `cidr` | the three built-in stages of the scout that builds [the inventory](#an-inventory-before-testing) of a wildcard or a network |
| `hosts` | no stage: the named hosts are the inventory, and scouts read what the scans stored of them |

An entry with an `objective` replaces the default whole, on every kind of work. One without it changes only the keys it
names.

On a live target the `skill` and the `refs` of the entry, or of its default, come second. Where the map holds a service that
MAGI has a page for, such as a database or a Jenkins, the session opens on that page, and the entry's material follows it. So
does every later stage of the target for which nobody named a skill.

The harness also gives a session skill pages on its own ([the overview](overview.md#steers-and-skills)).
`coordinator.log` says so (`skill attachment delivered: …`), and it never replaces a steer of yours.

### The first stage on a live target

A test may need an object in the application, such as an order or a second user. The session then creates its own and
registers it first, so that it stands on the cleanup list from the start.

Each creation is a decision. In a supervised run it waits for you, unless `roe.fixtures` is `own`, which approves such
objects and logs them. Denied, nothing is created and the session goes on without it. An account created this way comes
into use with the same approval; `magi deny --opening <n>` on its `account` gate ends that.

On a client's or a program's target, an object its author cannot remove, such as a message that was sent, waits for you
even under `own`. Your approval then covers objects of that type on that host, and your denial refuses them there, until
you change it with `--opening`. An unattended run denies it unless `roe.auto_approve` names `state-change`; one on the
way to a high or critical finding waits for you.

What the run learned of each kind of object is kept on the map: created, refused for the accounts it has, impossible
here, or only named so far. Later stages work within it.

### The first stage on a repository

On a code audit the first stages of a repository can wait for a request of the run's own, for a
[toolchain](provisioning.md#language-toolchains-ids-toolchain-) the pod lacks; other targets go on.

### From a list of hosts to the report

A client's hosts arrive as a file, and what goes back is a report of what the recon saw, host by host. Nothing is tested
on the way.

1. **Create the engagement.** On the create page choose External surface and a client as the owner, and give the file
   under Scope as **A list of hosts**. Or on the host:

   ```bash
   magi new acme --work external-surface --owner client --list hosts.csv      # --column NAME for another column
   ```

   The answer counts the hosts and lists the refused lines. [A list of hosts](engagement-files.md#a-list-of-hosts) gives
   the form of the file, and how to mark the hosts the client named first.

2. **Check the depth.** `magi config show --eng clients/acme` shows `roe.depth: recon`, the default here.

3. **Start.** The pod of a client's engagement stands [behind a gateway](engagement-files.md#pods-vpn-and-tools) that refuses
   what the scope does not open. The public sources that MAGI's own scans ask are open; put one the client does not want
   asked in `scope.out` first. Press **Pod up**, then **Start**, or run `magi pod up` and `magi start`. While the pod is
   being made Start is refused and says so; it is available by itself once the pod is ready.

4. **Confirm the goals** in Needs you, or with `magi approve coordinator`. The harness then resolves the names, scans
   the common ports, reads the web replies, certificates, scripts and SSH services, and runs its detection templates.
   Scouts read what those runs recorded.

5. **Answer Recon complete.** The run stops there and asks. [The next section](#recon-complete) says how to read it.
   **close out** ends the run on the recon alone and writes the documents.

6. **Read the report.** `inventory.md` holds the hosts. It is in the engagement directory and under **Report** on the
   Findings page, beside the executive summary, the technical report and the ledger document.

To go on to testing once the client has approved it:

```bash
magi set roe.depth testing
magi inventory promote a.example.com,b.example.com "approved by the client"
magi finish-withdraw "the client approved the testing"      # only if you closed out with a goal not met
magi start                                                  # when no run is live
```

A private range that was finished under `recon` still owes its sweeps of file shares and directories:
`magi reopen 10.0.0.0/24` has them run.

**Adding hosts later.** `magi scope import more-hosts.txt` adds them, `--first` marks them, and `--out` excludes them. A
host added after the scans of its step are over is listed as not surveyed until you ask that step again, as follows.

**Asking a step again.** A scan that failed or was refused leaves its step without a result. Recon complete and
`inventory.md` name the step by its id. Mend the cause, then reopen the step and, when it is closed, its row. The hosts
the scope names share the row `+hosts`:

```bash
magi facet reopen +hosts FT-3 "the resolvers answer again"
magi reopen +hosts
```

**Opening a group that was closed.** When a host that answered begins to refuse the run, with a block page or a 403 on
every path, the harness closes it, together with the hosts that share its CDN or its address. Nothing new reaches them,
and the rest of the list goes on. The activity feed, Recon complete and the list of hosts name the group, the sign that
was seen and the command that opens it. Once the client agrees:

```bash
magi scope rule remove shop.example.com        # opens the whole group; any host of it will do
magi scope rule allow shop.example.com         # opens this host alone
```

The scans that left the group out must be asked again, as above.

### An inventory before testing

A wide scope can be mapped before anything in it is tested. The run then keeps an **inventory** of the hosts it finds,
and a host becomes a target only when it is promoted. An external surface works this way by itself, and so does a
pentest, a red team or a bug bounty whose scope holds a range. [The
settings](engagement-files.md#a-wide-scope-an-inventory-before-testing) `admission`, `roe.depth` and `promote_after`
decide it. Set them before the first start.

The hosts the scope names share one row, `+hosts`. A wildcard or a network has a row of its own.

#### What the run does

1. The harness looks for what the scope holds. On a domain it asks the public sources and the web archives for names. It
   also tries a list of common ones unless `roe.scan.brute_force` is `off`, as it is on a client's and a program's target
   until you set it. On a private network it sweeps for live hosts. A scout then adds the names and addresses that other
   public sources hold, and a second one resolves them and says whose they are. Neither contacts the client. Two more
   searches start on a domain or on the named hosts [once you ask for
   them](engagement-files.md#what-the-harnesss-own-runs-send): one of a search engine, one of public code.
2. The harness scans what the scope covers. Each scan is a step of the row, and so was each search of the first point:

   | Step | What it looks for |
   |---|---|
   | discovery | host names of a domain, live hosts of a private network, and what the two searches find |
   | census | open ports, web replies, certificates, SSH services, a domain's mail servers and what it publishes about mail in its name, and the addresses and secrets the scripts of the web pages hold |
   | web archives | addresses three public archives hold; those worth a look are then asked for once, 50 a host at most |
   | tenant | whether a domain has a Microsoft tenant and how it signs in |
   | sign-in | sign-in documents and login portals; no login is tried |
   | detection | known flaws and exposures of the products and services the census recognised, by nuclei's templates; none that logs in or is marked intrusive, dos, fuzz, bruteforce, rce or sqli |
   | takeover | names that point at a service nobody holds; nothing is claimed |
   | exposed files | `.git`, `.env`, backups, status pages; what a file holds is never recorded |

   On a private network only its sweep, the census and the detection run, without scripts and mail. Its file shares and
   directory are looked at only under `roe.depth: testing`. Hosts listed by names of the inside get the same scans but
   the sweep, once the pod has resolved them.
3. Scouts read what the scans stored, several at once, and leave a line on each host: what stands out, or that nothing
   does.

The scans and the reading are the steps of the `external-methodology` checklist. A red team does not hold it: there the
harness sweeps a private range, and its scout starts what other scans it finds useful. Name it under
[`checklists`](engagement-files.md#the-checklists-a-row-is-held-to) to have the harness run them all.

Some of these scans tell the names of the scope to others: the archives, Microsoft, the public sources and resolvers, and
the two searches. [Names of the inside](engagement-files.md#names-of-the-inside) says which names go out and how to keep
them in.

**Keeping a scan out altogether.** [`roe.scan.never`](engagement-files.md#scans-that-never-run) lists the scans that
start on no row of the engagement, whoever asks. The row says so where one of them would have run.

**Leaving a scan out of one row, or making it again.** Each scan is a question of the row, with an id such as `FT-3`:

```bash
magi facet rule-out +hosts FT-3 "<reason>"      # before it runs
magi facet reopen +hosts FT-3 "<reason>"        # once its cause is mended; then, if the row is closed: magi reopen +hosts
```

**Telling the scouts something.** A steer is refused on such a row, since several scouts read it. A standing order
reaches them all: `magi order --rows=+hosts "ask nothing of the payment pages"`.

**Default logins.** Where `roe.scan.default_credentials` is `gated` and the depth is `testing`, a gate asks before
default logins are tried. It names the endpoints with their products, the first 20 of a longer list, the most logins one
endpoint is sent and the most that try one account at one service, both as counted for this run. The second is
[bounded](engagement-files.md#what-the-harnesss-own-runs-send) on a client's and a program's target alone. Approved, the
check runs once, at those numbers; one that fails asks again, for the services it had not begun to try. Denied, it never
runs on that network or list of hosts, whichever row asks.

The question holds nothing but its check. The row of the network or list closes beside it, shown as deferred, and its
hosts may be promoted. Answered later, the check runs or is recorded refused all the same, and the row is then covered;
a goal of coverage is met only then. To take a yes back before the check has started, type `/defer <row>`: nothing
starts on a row you set aside, whether you answered before or after, and a question still open there stays open.
`/reopen <row>` puts the row back to work and lets the yes stand. A check that has started goes on to its end. What a
check finds on a host after the row closed stands in the list and wakes the planner, but a scout reads that host again
only after `/reopen <row>`.

#### Reading the list

The Targets page shows the list under **All hosts**, and `magi inventory show` prints it. The hosts stand in this order:

1. those the client named first;
2. those on which a flaw was seen, a landed default login at the top;
3. those with a sign of one;
4. those with something to look at, without a sign of a flaw;
5. the rest, by the best answer they gave: a page, an open port without web, a redirect, an error, and a refusal of
   every page;
6. those at which nothing answers.

Two groups stand apart. A host **not seen** is one some scan has not reached: its line says which. A host **found on the
way** is named by what the run recorded, such as a certificate, but by no entry of the scope: no scan asked it anything.
Add it with `magi scope add in <host>` if it belongs to the client, and ask the steps again.

A host whose domain has name servers that fail or refuse is not seen either, and Recon complete says why: `REFUSED`,
`SERVFAIL` or `no reply`. Where a resolver answers that the whole domain does not exist, its hosts stand among those at
which nothing answers, and the activity feed alone says that the resolver `knows no such domain`. For names of the inside
that is most often the wrong resolver, as when the VPN is not up: mend it, then ask the step again.

A host said to be **refused by a firewall, not seen** was not asked for the exposed files, because a firewall in front of
it refuses their names; that is no clean result. Once the client lets your address through, have a session ask one of the
refused addresses again and record the status it answers: the newest record counts.

Labels say whether a host looks like a test or a production one and what kind it is; filter by them on the page or with
`--label <id>`. A place in the list is a hint for you, not a verdict: nothing is promoted for it, and no text of a
session moves a host.

`content/rank.yaml` holds the order, `content/labels.yaml` the labels and `content/families.yaml` the kinds of
detections, for every engagement. Move a row of `rank.yaml` to move its hosts. A file that does not read stops the runs
and is named with the line. `magi state content-gaps` prints what the scans saw that these files hold no row for.

#### Looking closer without testing

Under `recon` a scout only looks. It reads what the scans stored, runs a few tools that log in nowhere, and has the
harness send plain requests that write nothing. The harness cannot tell when an address creates something from an empty
POST: name such addresses in the brief as not to be called, which makes a standing order of it. Each request the harness
sends for a scout is a line of `evidence/requests.tsv` in the pod's workspace, with its status and size.

To have one host looked at whole, [pick it by a lead](#settling-a-lead-without-testing-the-host). Its scout may need a
request with a body. Then **Send a scout's check** under Needs you shows the exact request, or the template, and why.
Nothing is sent before you answer, in any mode. Read whether it only reads; no method or name says so for certain.
`run it` allows that text on those hosts for the rest of the engagement, and `refuse` sends nothing. To turn an answer
round later, press the button on the decision, under **History** of its target, or run `magi deny <target>` or
`magi approve <target>`, which lists the openings, then the same with `--opening <n>`.

#### Recon complete

When the rows are finished and hosts still wait for a promotion, the run does not close out until you have approved this
once. It opens **Recon complete** in Needs you, in every mode; an unattended run ends `paused` at it. It also opens
while a scan you did not rule out has no result, its results are unread, or a group of hosts stands closed for a block.
`magi gates` prints the same text. It shows:

- each goal not met yet, and under `recon` the records that answer it or the word that none does;
- what the scans left: each step without a result and why, the hosts it did not see, the groups closed;
- what is yours to decide: the hosts found on the way, and the leads nobody settled, those the planner would look at
  first;
- how many hosts await a promotion.

What to do then:

| You want | Do this |
|---|---|
| more of the recon | mend the cause and ask the step again, or pick a lead's host. The ask goes away and comes back when that is done |
| to end on the recon | **close out**, with nothing promoted. Under `recon` that declares met the goals shown with records |
| to test some hosts | turn the depth to `testing`, promote the hosts, then approve the ask if it still stands |
| to wait | **keep open**; the run asks again at its next end |

A goal whose records do not convince you can be reworded first: `magi goal edit G-3 "<new sentence>"`. What was named
for the old sentence no longer counts.

When you close out with a goal still unmet and nothing left to test, that is the finish of the engagement:
`magi finish-withdraw "<reason>"` takes it back.

#### Promoting

```bash
magi inventory promote a.example.com,b.example.com "a flaw was seen on both"
magi inventory promote ext:0123456789ab                     # a cluster of hosts that look alike: its first host
```

The page does it from the host's pane. Each promoted host becomes a target with its own first look and handlers. One
command takes 30 hosts at most. A promotion never widens the scope: a host no entry covers is
refused until you add it. Under `recon` every promotion is refused.

On `direct`, the planner may propose promotions once you add `promote` to
[`coordinator.planner_directs`](#what-it-may-do), at most 120 targets a run (`budgets.target_budget`). In `supervised`
mode its proposal is a card. In `auto` it is denied, and you promote yourself. On a client's or a program's engagement,
`promote` under `roe.auto_approve` lets the run take it without you, once you have approved Recon complete: write it
only when the planner may begin testing on its own.

#### What the client gets

`inventory.md` holds what the scans recorded, and nothing a session wrote: the hosts in the order of the list, what
looks wrong with the severity the tool gave it, an entry for each host of the scope or with something recorded, and what
was not seen. Detections stand there as observed, not verified. A leaked secret is named by its kind and place, never by
its value. A domain whose published records ask nobody to refuse mail forged in its name stands under what looks wrong;
what any other domain publishes is in its entry alone, and so is that of a domain only the inside resolves.

## What the operator sees while it runs

A page of the web follows the run by itself; no reload is needed. The sidebar has five pages, and lists the engagements
that have a run live or a question waiting:

| Page | What it is for |
|---|---|
| **Needs you** | answer the gates of all engagements, find an engagement, create one |
| **Archive** | open, restore or delete an archived engagement |
| **System** | the runners and their tests, the containers and the host agent |
| **Audit log** | every operator action |
| **Settings** | `harness.yaml`, field by field or raw, and the colour scheme |

An engagement has a page of its own with these tabs:

| Tab | What it holds |
|---|---|
| **Overview** | the run, why it ended and its phase, what waits for you, the workers at work and the goals with what you can do to each, the worst findings, the newest journal lines |
| **Targets** | under **Targets** the plan and each target with its state, stage, questions and commands; under **All hosts** the hosts of an inventory |
| **Findings** | findings, leads, dead ends and the report, each a list that opens beside itself |
| **Planner** | where the run stands, the conversation with the planner, its cards and the gates that wait for you, and the input for messages and commands |
| **Notes** | what the planner decided and why, by kind or since you last looked, the standing orders with their withdrawal, and what it wrote down for itself |
| **Activity** | the live log, the sessions, the pod's jobs, the workers' calls, what the pod asked of the web where a gateway stands before it, and the raw events |
| **Intel** | the ways to the goals met and the grave effects, the hosts held, the credentials, where each account got in, was refused or was not tried, the artifacts and what the run still has to clean up |
| **Settings** | the engagement's own settings, and whether the run has applied them |

In the input of the Planner tab `/help` lists the commands and `@` mentions a target or a finding. Enter sends, Shift+Enter
breaks the line.

The pictures show an invented engagement. A target opens beside the list, with its state, what can be done to it now and
its work:

![The Targets tab with one target open](images/targets.webp)

A finding opens with its review, its proof and its write-up:

![The Findings tab with one finding open](images/findings.webp)

The planner answers in its thread, and what it proposes waits on a card until you approve it:

![The Planner tab with where the run stands, a proposal and a gate that waits](images/planner.png)

Under Intel the ways run from left to right to the goals that were met and the grave effects that were proven. A step
opens under the picture with the technique, the proof and the finding of each step on its way. Where the run holds something
on several hosts, Hosts shows them by network:

![The Intel tab with one way open](images/intel.webp)

### Answering a gate

A gate under Needs you, or in the conversation with the planner, is a card: who asks, what is asked, everything the
decision covers, and the answers. Read what it covers, because the decision applies to that and not to the wording of the
request. The buttons are the gate's own options, or Allow and Deny. Hold the pointer over one to read what it does; where
its word does not tell, that stands beside it. A note goes to whoever asked. The run applies the answer at its next pass,
or the next run does when none is live.

Which gates a run answers by itself depends on the mode, the target owner and the kind of work.
[The gate policy](architecture/gates.md#gate-policy) has the whole table. These are among those that wait for you in every
mode, but for the exception named:

| Gate | When it opens | The answers |
|---|---|---|
| bulk delete | a worker's command deletes what it does not name one by one, by a pattern, a date or a list, all rows of a table, a store's whole tree, or what a copy finds only at its destination; among its own files in the pod nobody is asked | an approval lets that command run once; a denial keeps it refused on that target |
| destroy, stop, flood | on a client's or a program's target a worker's command destroys a store or a tree whole, in the pod outside its own files too, stops or restarts a machine or a service, or is run for the load it makes; the card shows the command, the machine it runs on, what carries it there and the line it stands in | as for a bulk delete |
| stall | the last three stages of a row's own work brought no new evidence | `go on`, best with a note that names a new direction, or `set aside` |
| attempt ceiling | a target has used all its tries. A `ctf` run with a cost ceiling set, and not reached, grants them by itself | an approval grants as many again |
| goals the planner proposes | the planner stated a goal from what the run found; the card names each with the record it rests on. Nothing waits for it, and a run may end with it open. A `ctf` run never asks | `confirm` puts them in force, and the run goes on until they are met; `turn down`, with your reason, withdraws them. `magi goal confirm` and `magi goal withdraw` take one of them alone |
| crack | a worker wants to crack a hash offline with anything but [a word list your brief names](engagement-files.md#cracking-without-a-question); the card says what it tried first | an approval covers that hash or hash file for that target alone; a denial stands until you change it with `--opening` |
| cost ceiling | the spend reached `budgets.max_cost_usd` | an approval sets the ceiling to what was spent plus the amount the card names; a denial stops the run. That amount is the first ceiling again, unless you set another: `magi set budgets.cost_unit_usd 10` |

A `noise` gate asks about a command that sends many requests to one host without a pause of a second between them: loops
of 100 or more in all, of 10 or more where each may try another password, one whose length the command does not show, or
a brute-force tool. A full BloodHound collection asks at the same gate. An approval covers that kind of request on that
host for the rest of the engagement. Where [a limit on logins](engagement-files.md#how-often-an-account-may-be-logged-in-to)
or a client's lockout policy holds, the gate also asks before logins past it and before those that MAGI cannot count; that
approval covers the accounts it names, until the time it gives.

Before a session changes something on a client's or a program's target, or deletes one thing there that it did not make, it asks
at a `state-change` or a `destructive` gate and says what the step is. A command that shows such a step is refused until you
allowed one. Your approval then covers the steps of that kind until the session's present stage ends, a `destructive` one any
change too; one for the removal of a clean-up item covers that removal alone. MAGI does not compare a command with what was asked, and it sees no change that a `POST` makes. On a lab and on your
own target such a command runs, and only a bulk delete is refused until you answer.

A step of a kind that [`roe.refused`](engagement-files.md#steps-refused-for-good) names opens no gate: it is refused.

### When a target waits

| The Targets page says | What it means, and what you can do |
|---|---|
| **on hold** | a question holds it. Answer `go on` or `set aside` in its pane. A steer is read only once it is released |
| **Waiting on the run** | another target holds the account or the port it needs or is logging in with the account, a gate of another target decides about it, or the tunnel it is worked through is down, which one target is given to repair; the line below says which. It starts by itself later. Where the account is held, another account lets both run |
| **Marked stuck** | its stages bring no progress, or its tries are nearly used up. The next session runs on another model when the handler has a `stuck_escalation`; you can steer it |

A worker that finds two targets disturbing each other over an account asks to have it `exclusive`. Once approved, one
target at a time uses it. The change waits until the targets already worked on the account's host have ended their
sessions and jobs. On a target at work, **Cancel the session** also ends its jobs, and **Put the target on hold**
leaves them running. A job left behind by a session that is over is ended with `magi cancel <target> --yes`.

### The run's phase

| Phase | Meaning |
|---|---|
| Starting | the checks and questions before the first worker |
| Working | a goal is unmet, or none is in force |
| Goals met, settling | nothing new starts; what is owed is finished |
| Finishing | you gave `finish` |
| Ending, Closing out | the last sessions hand back; the documents are written |

The run's spend stands beside it, against its ceiling. Pressed, it shows the spend by model, and apart what the turns
that answered you cost, which the ceiling does not count. A `≈` marks the calls of a subscription, shown at what the
same work costs by the API's prices; a `~` marks a price estimated from the binding.

## Reading a run afterwards

Start with `debrief.md`; its main part is also under **Findings › Report**. That part opens with the goals and one line
on how the run closed: `CLOSED goals met`, `CLOSED finished by the operator`, or `NOT CLOSED` with what is unmet. Then:

| Section | Read it for |
|---|---|
| coverage | the targets not closed, held and set aside, and those `closed, never tested` |
| documents | which one was accepted, promoted without a review, or not promoted ([what each means](#the-documents-a-third-party-reads)) |
| findings | each with its review; of the accepted ones, `confirmed by` and `lowered by` name the second opinion on a high or critical one, and `unconfirmed` says there was none |
| Not tested | target by target, the leads and steps left, the ports nothing asked, and the questions only the client can answer |
| rulings | what the planner and you ruled out, and the standing orders |
| usage and run account, in the file alone | the tokens and the cost per model and role, what the cache served, when each result was reached and at what cost, and how long gates waited |

The results are files in [the engagement directory](engagement-files.md#where-files-live): the documents, the accepted
drafts in `findings/`, each session's record in `transcripts/`, and the log in `coordinator.log`. The log hides provided
secrets. The transcripts hide nothing: treat them as secret.

On the host, these commands read the ledger and change nothing:

| Command | What it prints |
|---|---|
| `magi state metrics` | the figures of the run, as JSON |
| `magi state account` | the story of the run: its milestones with the spend up to each, how long you were waited for, what the work yielded |
| `magi state invariants` | where the run broke one of the properties of [`run-properties.md`](run-properties.md). A breach fails nothing: it says where to look |
| `magi state access` | each account by what its logins gave: the hosts it got into and with which right, those that refused it and, once it got in, those where it was not tried |
| `magi state facets [<target>]` | the questions of each target and what became of them |
| `magi state content-gaps` | what the scans saw that `content/families.yaml` or `content/rank.yaml` has no row for, so that it raises no host |
| `magi state usage --by-role` | what each role sent, and what the cache served |
| `magi state view [<view>]` | one view of the state, `brief` when none is named; `--help` lists them |
| `magi state events` | the ledger's events, one a line, as JSON |
| `magi state transcripts` | the last 50 commands and other calls into the pod, `--worker` for those of one session |
| `magi state verify` | whether the ledger's stored state matches its events |
| `magi eval report <dir>...` | what a group of runs came to, or whether a second group did better ([how to compare](architecture/tooling.md#comparing-groups-of-runs)) |

`magi state export` writes the whole state to `state.json` and `map.json`, in the engagement directory or in the existing
one that `--out` names.

**What you did yourself.** The Audit log page holds every command and every change made through the web,
refused ones included. An archive takes its lines with it.

**Archiving.** `magi archive` puts an engagement away under `engagements/_archive/`; it is refused while a run is live.
With `--purge-evidence` it also removes the pod MAGI created, the evidence, the attachments and other stored tool output,
the gateway's files, the transcripts, the planner's thread and the run logs. The ledger, the findings and the documents
stay. `magi ls --archived` lists the archives, `magi restore` brings one back, and `magi delete-archived` removes one for
good.

**Going back to an earlier state.** Restore an archive. Never copy a file over `magi.db`, not even a backup of it. When
you move an engagement directory by hand, take `magi.db-wal` and `magi.db-shm` along.

## Troubleshooting

**A run that will not start.** `magi run` prints why: no binding is configured, a setting or the scope does not
validate, or a file the prompts are built from does not read (`content invalid`, with the file). `magi start` and the
web's **Start** answer the same and start nothing. What a run meets only once it has begun, such as a provided
credential it cannot place in the pod, stands at the end of `coordinator.out` in the engagement directory. Correct it and
start again. When such a file breaks during a run, the run
ends `stopped` with the same words in its journal, and goes on from there at the next start.

**A command that takes the machine's memory.** By default nothing limits what a pod takes, and a tool that keeps all it reads
can fill the host's memory. Set a limit with `magi set pod.memory 16g` and run `magi pod up`, or press **Pod up**, while the
run goes on. [Pods, VPN and tools](engagement-files.md#pods-vpn-and-tools) tells what happens at the limit.

**A model that is passed over.** Under *Cooling down*, the System page lists the models and providers that rest after a
rate limit, an outage, a refused spend or an expired login, with the time it ends. *End the pause* beside one ends it
early, a provider's with those of its models. It works while a run is live: new sessions try the model again at once,
those of that run within two minutes. On the host, `magi runtime cooldowns` lists them and
`magi runtime end-cooldown <name>` ends one, as `magi runtime cooldowns --clear <name>` does;
`magi runtime cooldowns --all` ends them all. A rate limit rests the whole provider, unless
[its models are metered apart](models.md#bindings-and-roles). After a runner update or an image rebuild, run
`magi runtime conform`, which tests every binding.

**A ledger that is not opened.** The ledger has a version of its own. MAGI reads those from its floor up to its own, and
none of a newer MAGI; the floor may be the present version, and then no older ledger opens. Needs you, or the Archive
page for an archived one, then says that its ledger does not read, and why. To read it or deliver from it,
[go back](install.md#going-back) to the version that wrote it. To put away one that is too old, `magi archive` and
`magi delete` say which directory to move or remove by hand; then run `magi audit sweep --yes`.

**A ledger whose check fails.** When `magi state verify` prints a mismatch, `magi state rebuild` makes the stored state
again from the events.

**The stack, Exegol, or the host agent.** [What goes wrong](install.md#what-goes-wrong) lists their messages. Never name a
container of your own `exegol-…`: the Exegol wrapper crashes on one it did not create.

**Old runner sessions.** `magi runtime prune-plan` counts those no engagement can resume, and `magi runtime prune --yes`
deletes them. It is refused while a run is live.

*Read next:* [engagement-files.md](engagement-files.md), for pods, VPN, the settings of an engagement and where its
files live.
