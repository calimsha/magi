# The ledger

The ledger is the record of an engagement: what happened, and what is true now. It is one SQLite file, `magi.db`, in the engagement directory. Every change of the engagement's state is an **event**, a row of an append-only log. The **snapshot** is the present state, computed from that log and stored beside it. The **run tables** hold what the harness measured, such as tokens and commands, and are no part of the state.

Two rules hold everywhere. State changes only by an event through the store, and the snapshot can be computed again from the log at any time.

## Events and the write path

An event holds its position in the log (`seq`), its time, its kind, its actor, the row it is about when it names one, its payload and the version it was written at. The kinds are a closed list in `state/kinds.py`. Each has a typed model and a **fold**, the function that applies it to the snapshot. The actor is the operator, the coordinator, the planner, the harness or a worker, `worker:<id>`. A worker's event also carries a stamp with the session, role and row that wrote it. The harness sets the stamp, never the worker.

The store has three write calls:

- `apply` records one event.
- `apply_many` records several that stand or fall together.
- `apply_decided` records the decisions of a coordinator's pass. Rows may have changed since the pass read them. A decision that touches such a row comes back unrecorded, and the pass decides it again.

A write is one transaction. Each event is admitted against the state the one before it left, folded, checked and stored with the rows it changed. A refusal at any step raises `Refused` and leaves nothing of the whole call. An admitted event can bring others into the same write: the close of a row, for example, brings the close of its gates.

The first event is `engagement.init`, which names the engagement, its kind of work, its target owner and its mode. The store refuses any other event before it.

![How a change is recorded: one way in, its checks, then event and state stored in one step](../images/ledger.svg)

### Reading

A process keeps one snapshot of a ledger and lends it to every reader without a copy. It is frozen: a write into it raises `TypeError`, and a reader that has to change something copies that part with `frozen.thaw`. A later event replaces the snapshot and never changes the one a reader holds.

Some data is not in the snapshot but in tables, the map above all. A reader that needs both takes them in one block, `borrowed` or `pinned`, so that they show the same position of the log. Without the block, the ledger may have moved between the two, and the second read raises `StaleRead`. A pinned block sees that one version of everything, holds up no writer, and must not write itself: it decides, and its caller applies the decision afterwards.

*In the code:* `state/store.py` (`EventStore.apply`, `apply_many`, `apply_decided`, `snapshot`, `borrowed`, `pinned`, `StaleRead`), `state/kinds.py`, `state/models.py` (`AnyEvent`, `Stamp`), `state/fold/registry.py` (`follows`), `state/frozen.py` (`freeze`, `thaw`), `state/refusal.py` (`Refused`).

## Admission

Admission decides whether an event may be recorded, in five steps:

1. The event gets the one form it is stored in: a host name in lower case, for example.
2. The actor is checked: who may record this kind, and on which row ([Who records what](#who-records-what)).
3. The secret gate looks for literal secrets ([Secrets](#secrets)).
4. The kind's own rule refuses what the state does not allow.
5. A second rule of the kind, where it has one, asks the history, such as whether an approval is left to use. It reads projections as they stand inside the write, so two writers cannot use the same approval.

All refusals belong here, and the fold has none. What admission finds out is written onto the event. That is how a finding gets its number, and how a hand-back records that its verdict did not count. A replay reads those fields and asks no rule again, so a rule changed later binds new events alone.

Findings and leads share the numbers `F-NNN`. Dead ends are `DE-n`, fixtures `fx-N`, other cleanup items `cl-N`, and the facets of a row `FT-n`.

*In the code:* `state/fold/registry.py` (`NORMALISE`, `ADMIT`, `ADMIT_PROJECTED`, `check_actor`), `state/store.py` (`EventStore._admit`, `admitted`), the hooks beside each fold in `state/fold/`, and the stamped fields in `state/models.py`.

## Folds and replay

A fold gets the snapshot, one event and the event's time, and reads nothing else: no clock, no file, no setting. It never refuses. A fold that meets a row that is not there says so in its line and changes nothing. So the log always folds to the same snapshot.

Each kind declares in `TOUCHES` which sections and rows its fold changes, rows it removes included. The store writes the declared rows and no others. A fold that changes a row it did not declare leaves the stored snapshot different from the replayed one. A section that only some events of a kind change is declared for those alone, because a replay gives a version to every section an event declares: declared for all of them, a section added later would have one in the replay of an older ledger and none in its tables, and the ledger would no longer verify.

A field nobody recorded is absent, or null in the few fields that start so. An absent flag reads as false. An absent attribute of a directory object means unknown.

After the fold, the store checks the touched rows. Each must have the columns its section declares, with values of the right type or from the right closed set. A few rules across rows follow: an active handler has an objective, unless it runs aside, a row's state and verdict fit together, and the active handlers stay within the concurrency limits.

`magi state verify` replays the log and compares the result with everything that is stored: the snapshot, the section versions, the projections and the change feed. It writes nothing, and exits 0 when they are equal and 1 when not. `magi state rebuild` replaces the stored state with the replay. It leaves the log and the run tables as they are.

*In the code:* `state/fold/registry.py` (`fold`, `TOUCHES`), `state/db.py` (`check_shape`, `persist`), `state/rules.py` (`check_protocol`), `state/store.py` (`EventStore._validate`, `verify`, `rebuild`), `cli/state_cmd.py`.

## The snapshot

The snapshot is two documents, the state and the map. The map holds the hosts and components that workers observed, and the state holds all else. `magi state export` writes them as `state.json` and `map.json`. Each section has tables of its own, created from one declaration in `db.SECTIONS`. A section that holds nothing is absent, apart from those a new ledger starts with.

| Section | Holds |
|---|---|
| `engagement`, `control`, `last_seq` | what the engagement is, with its mode; the counters and limits in force; the position of the last event |
| `coverage` | one row per target, per lead of a host and per audit surface of a repository: its state, verdict, review and facets |
| `attempts` | what was tried on each facet, and how it ended |
| `handlers` | per row, the handler's status, its session, its stage in course and its last hand-back |
| `stages` | per row, the next stage that no session has started ([`stages.md`](stages.md#where-a-stage-comes-from)) |
| `target_memory` | what the coordinator must remember of a target and nothing else in the ledger tells ([ADR-0037](../adr/0037-a-rows-next-stage-is-one-ledger-entry.md)) |
| `queue`, `facet_rank`, `picture`, `planner_status`, `picture_reset`, `orders` | what the planner directs: the rows to start first, the order of the facets, its picture of the engagement, what it last told the operator of the run and the position of the picture's last reset; the standing orders, one read from the brief with the source `brief` (its sentence and the lines over it that it uses stay in the event) |
| `goals`, `goals_met`, `finish`, `stop` | the goals, the declarations that one is met, the operator's finish and why the run stops |
| `gates` | the gates not yet closed ([`gates.md`](gates.md)) |
| `findings`, `drafts`, `deliverable_reviews`, `report_text` | findings and leads, the versions of each draft, the reviews of documents and the text of the executive summary |
| `dead_ends`, `attack_chain`, `chain_ends`, `chain_reaches` | what was tried and does not work; the chain links, the ends each joins and the targets it reaches |
| `cred_approvals`, `accounts` | what is known of each credential; whether it may be used and how rows share it |
| `cleanup`, `listeners`, `supports`, `helpers` | loose ends and fixtures on targets; the ports booked for listeners; the jobs of the pod that carry several rows; the helper bookings |
| `scope`, `scope_rules`, `scope_counted` | the entries of `engagement.yaml`; the allow and deny rules; the hosts a call named that `ctf` is about to allow |
| `steers`, `session_reads` | the steers, and how far each session has read what is addressed to it |
| `hops`, `guardrail_blocks` | changes of a session's model binding; refusals by a model |
| `pipeline_runs`, `artifacts`, `known` | the newest run of each pipeline; bulk outputs kept as files; tables of known endpoints |
| `inventory`, `surface_notes` | the assets a wide scope holds; notes a screen helper leaves for the next one |
| `directory`, `shares` | objects of Active Directory domains; SMB shares |
| `hosts`, `components`, `host_addresses` | the map; the addresses recorded for each of its hosts beside its key, with who recorded each first |

`inventory`, `hosts` and `components` can hold tens of thousands of rows, so no copy of the snapshot holds them. They are asked in their tables, and a write loads only the rows it names. The **instances** of a finding, the places its flaw was seen, are kept apart in the same way. The finding's row has a summary of them, and `EventStore.instances` reads the records.

### Section versions

Each section has a version, the position of the last event that touched it. A process whose snapshot is behind reads only the sections whose version moved. Derived data that rests on some sections is kept until one of those moves. `engagement`, `control` and `last_seq` have no version and are always read.

### Projections

A **projection** is an answer derived from the ledger that is asked often, such as the gate history or the names of a host. It is kept up to date by the write itself, so that no reader walks the log. It is declared beside the folds with the sections and kinds that move it, an update from one event, and a full computation that the update must equal. Like a fold, an update reads only the ledger.

All projections are tables but two, which live in memory: the index of account leases and the highest number a facet of a row has, from which a new one takes the next. A change of what a projection holds needs a higher `version` in its declaration. The next writable open then builds the table again.

### The change feed

The change feed tells a reader which rows were touched since a position. The coordinator's pass uses it to look again only at what changed, and the web to tell whether a page is still current. It keeps one entry per row, not one per event, and may name a row that did not change in the end. Where it cannot answer, as after a rebuild, the reader reads everything once.

*In the code:* `state/db.py` (`SECTIONS`, `OBSERVED`, `persist`, `section_versions`, `changes_since`), `state/rules.py` (`STATE_SKEL`, `MAP_SKEL`), `state/instances.py`, `state/findings.py` (`summarize`), `state/fold/projection.py` (`table`, `memory`, `Delta`, `repair`), `state/changes.py`, `state/store.py` (`EventStore.projected`, `memo`, `changes`), `coordinator/passes.py`.

## Versions and floors

Events and tables have separate versions, and each has a floor, the oldest this MAGI opens. A ledger below a floor is refused when it is opened, for reading too, and nothing in it is changed. The refusal names the versions on both sides. A ledger whose tables are newer than this MAGI is refused as well, and so is a newer event when it is read.

A new kind, a new optional field or a new value raises the event version. New fields are optional, so old events still parse. A change that old events could not follow waits until the floor rises. So does a change of a table's shape: a field added to the rows of a table before then gets a table of its own beside it, and a ledger that lacks the new table is read without it. A changed rule of a fold is stamped onto the event at admission, and old events replay as they were recorded.

A read-only open never writes. Why the versions work this way is [ADR-0006](../adr/0006-events-are-admitted-outside-the-fold.md)'s.

*In the code:* `state/models.py` (`EVENT_VERSION`, `EVENT_FLOOR`), `state/db.py` (`SCHEMA_VERSION`, `SCHEMA_FLOOR`, `check_version`, `init_schema`, `LedgerTooOld`, `LedgerTooNew`).

## The run tables

Three tables beside the log hold what the harness observed of its own work. They are written through the store, but they are no events, and neither a replay nor a rebuild touches them.

- **Sessions.** One row per worker: its role, model binding, backend session, target row, start, end and status, and what it came to. A resumed session keeps its row, and its counts of tool calls add up. A coordinator that starts closes the rows an earlier one left open.
- **Usage.** One row per model call: its tokens, its cost and the model that answered. A driver that reports only a turn's total gives one row per turn, so sums are always right, while a count of rows is not always a count of calls.
- **Transcripts.** One row per call to the pod, with a short summary. The output itself stays in the pod.

The transcripts index is what makes a proof checkable. The start of a job holds the whole command, without credential values where the engagement gates secrets, and an entry of its own says where a job started that did not start in the workspace. When a worker's wait sees the job end, the index takes the digest of its output and of the evidence files it wrote, up to fifty. It also holds the digest of each file a worker wrote by hand, so that such a file never passes for a command's output. A job nobody waited for has no digests. The rules of proofs are in [`worker-tools.md`](worker-tools.md#a-findings-proof). For a job that cracked hashes the index also says how that ended ([`sessions.md`](sessions.md#pod-work)).

*In the code:* `state/runs.py` (`Runs`), `exec/service.py` (`ExecService._record`, `_ended`), `runtime/worker_run.py`.

## The operator's notes

The operator reads a run as lines of notes, from two sources. A **journal entry** is prose for him, written by the coordinator, a session's tools or himself, with a category such as `run` or `target`. It changes no state ([ADR-0003](../adr/0003-journal-events.md)). Other lines are rendered from typed events: a gate's decision, a hand-back's summary, a row that was split. What a typed event says already is therefore never journaled.

Both come in one list from `queries.note_lines`, which is the only way to read them.

*In the code:* `state/models.py` (`Journal`), `state/queries.py` (`note_lines`, `NOTE_KINDS`), `state/fold/logged.py`.

## Who records what

The table in `state/kinds.py` says for each kind who may record it, and the store refuses everybody else. Workers record only through typed tools, never with a kind of their choice ([ADR-0002](../adr/0002-typed-record-tools.md)).

Each kind has a class, and the classes form three layers.

| Layer | Class | Holds | Example |
|---|---|---|---|
| terms | term | what the engagement may and should do | a scope entry, a setting, a goal |
| knowledge | fact | what its writer observed or judged | a finding, a map host, an attempt |
| operations | claim | what a worker registers about the running work | an account leased, a fixture, the use of an approval |
| operations | request | what somebody asks of the run | a steer, a queue, a rule for a facet |
| operations | control | what the run itself decides | a session's start, a gate's decision, the close of a row |

A fold writes only the sections of its own layer, and its admission reads its own layer and those above it in the table. So knowledge never depends on who runs at the moment. The registry refuses a fold that breaks this when it is registered.

### Control and requests

Control events have one writer, the coordinator's pass. A write of one must carry the pass's **grant**, a token held by the process that has the coordinator's lock. Another process that wants something decided, for example the web with the operator's answer to a gate, records a **request**. It holds the events asked for and the position of the ledger its author saw.

The next pass, of this run or a later one, settles each open request once. It applies the events as the author's, or refuses them with a reason. It lets the request lapse when what it named has changed since: the gate was asked again, the stage ended, or the run is another one. The receipt of the outcome is an event too ([`operator.md`](operator.md#receipts)).

### Workers

The stamp on a worker's event is checked first. It must name a session that is open in the sessions table with that role and row. Then the rule of the kind applies. A handler records on its own row, and a few kinds let the row of a lead name its host's row. A helper records only the kinds its role is listed for, such as map hosts.

A refusal leaves a record of its own only where a rule of engagement gave it and no gate opened: a `rule.refused` event, one for each session and rule, which holds no text of the call. The client's report counts them ([`run.md`](run.md#rules-of-engagement)).

What a parser reads from a tool's output is recorded as observations only, never as a finding or a credential ([`worker-tools.md`](worker-tools.md#auto-ingest)).

### The planner

The planner acts through directives, and each stands for one event, such as a queue, a steer or a lead. Opening an audit surface and withdrawing a goal go through a request. Which directives take effect, and which become cards the operator approves, is told in [`sessions.md`](sessions.md#the-planners-session).

*In the code:* `state/kinds.py`, `state/fold/registry.py` (`worker_kind`, `planner_kind`, `check_actor`, `handed`), `state/store.py` (`EventStore.grant`), `state/requests.py`, `coordinator/commands.py`, `coordinator/directives.py` (`TABLE`), `mcp/recording.py`, `mcp/autoingest.py`.

## Row names

A target goes by several names: the name of its row, the key of its host on the map, and every hostname that host lists. `rows.Names` decides which row a name belongs to. The first of these that fits answers:

1. the row of that name;
2. the row whose host goes by it;
3. the row whose map host has it as its key or lists it;
4. the row the scope attached it to as a virtual host, and then the row that owns its address, where the caller passes those.

A row of a range, of a wildcard or of the hosts named one by one stands for its hosts and is no host itself.

Beside the records it names, a row works those of the addresses its host holds ([Mapped hosts](gates.md#mapped-hosts)), as long as such an address is no row of its own. What is open there, the facts and the CVEs are work of the row. The rights on a machine are those of each row that works one of its addresses, whichever address a login named ([Credentials and accounts](#credentials-and-accounts)).

A lead that names a host belongs to the row of that host, else to the row of the host that holds the address it names. So one that names a second address is worked with its machine, unless the address has a row of its own. Its record keeps the address, and a lead whose own row is open stays there.

*In the code:* `state/rows.py` (`Names`, `names_of`, `row_names`, `machine`, `same_target`, `container_kind`), `state/facets.py` (`addressee`, `owing`).

## Directory objects and shares

An Active Directory domain is one record per domain, with its users, groups, computers, memberships and certificate templates. The SMB shares are one record per host ([ADR-0011](../adr/0011-tool-output-is-parsed-into-observations-at-call-end.md)). An object is keyed by its SID, or by its name until the SID is known, and then the two are merged. The newest record wins for each attribute it names.

Admission takes a session's record of a domain when the ledger holds the domain already, when a scope entry covers it and none excludes it, or when the host that served it is in scope. A refused domain is named in the reply with what to do. Recording a domain adds nothing to the scope.

The planner's own view holds counts per domain and no account names; it can open the names with `ledger_view` (`directory`). A handler's brief for a wide stage names the accounts with special rights.

*In the code:* `state/fold/directory.py`, `state/directory.py`, `state/views/directory.py`, `state/views/spawn.py` (`directory_brief`).

## The inventory

The inventory lists what a wide scope was found to hold: hostnames, addresses and services by their URL. An entry is no target, so it is kept apart from the coverage. Each has an ownership class, its evidence, whether it answered, the services seen on it and its place against the client's own list. Handlers, helpers, the ingest of several tools and the coordinator record it.

An entry has one key, however its name was written. A second record of the same asset is merged into it: names, sources and services add up, and any other field takes the newest value. A class other than `unknown` needs evidence.

Whether an entry was promoted is not stored. It is read from the coverage: an entry is promoted once a row goes by its host. Its place in the list is computed by `state/rank.py`.

While the recorded `admission` is `inventory`, the ledger refuses to split the row of a range into its hosts and to start a handler on it. No handler starts on a network's row under `map` either. What makes a host a target is told in [`scope.md`](scope.md#admission-and-promotion).

*In the code:* `state/inventory.py`, `state/fold/inventory.py`, `state/rank.py`, `state/fold/handlers.py` (`_spawn_by_inventory`), ADR-0031.

## Secrets

A credential in the ledger is a reference, never its value: `evidence/<path>`, `loot/<path>` or `ref:<id>`. This holds on every engagement ([ADR-0009](../adr/0009-credentials-are-references.md)).

Where the target owner's file says `secret_gate: true`, as for a client and a program, each text of an event also passes a secret detector. An owner that cannot be read counts as one that gates. Fields that hold identifiers are exempt. The names of known targets are taken out of a text before it is read, since a long hostname looks like a secret, also where one starts the name of a pod file (`<target>-check.md`). A refusal says where the secret stands and never quotes it.

### Credentials and accounts

A credential has two records. `cred_approvals` holds what is known of it: its type, its account, where it may work and which row found it. `accounts` holds what is allowed: whether it may be used, and how rows share it. The first is knowledge and the second operations, so no observation can approve a credential.

A provided credential is recorded approved, or pending when it is given while a run goes and the login check covers it. One the check finds not to work becomes pending. No gate can approve a pending one: a later check or start does. Any other credential waits for its `cred-use` gate, with two exceptions. A token obtained with an approved credential is approved with it, and `ctf` approves credentials without a gate. The store decides an approval again as it is written, so one never lands on a credential the operator denied, or on a token that comes from one.

Each command that uses a recorded credential on a target adds a `cred.use` event, once per credential, destination and session. It says that the login was allowed and names no protocol. What came of the login is an **outcome**, a `login.seen` event marked with who says it: a tool's printed line (`stdout`), a tool's database (`database`), the harness's login check of a provided account (`check`) or a session (`word`), which says it with `record_outcome`. It names the service, the realm, each host and, per answer, the accounts, with the credential where one is known. Its place says what the login gives a right on, the host or that service of it alone: a database's administrator holds the database. The answers are `admin`, `runs` (it runs commands), `opened`, `restricted`, `refused`, `locked` and `unseen`. An outcome that names no account takes the one its credential is a way to, or that of the nearest credential it was derived from.

One event holds one service and realm and at most 2,000 account entries, and a longer output is split into consecutive events in the order of its lines. NetExec prints no time of a login, so the time of a printed answer is its event's. The event creates, approves and changes no credential ([`security.md`](../security.md) C6).

A **right** is an account at a place with a strength: it logs in, it runs commands, or it administers. The access projection keeps a row for each account, realm, host, service, credential and place under the names the record used, and the names are tied when a right is asked for: a host by its machine, under every name the map gives it and every address it holds, a domain under every name its directory row does. So a login on a second address is a right on the machine, also where the address was recorded later. The realm of a host's own account is that host, so two accounts of one name on two hosts stay two, and an application's `admin` is not the host's. A credential that names no account stands for itself.

A right is as strong as the strongest of its ways, the credentials and services it was shown with. A tool's refusal where a login had worked puts the way in doubt and ends nothing. A session's word that it is refused ends the way at that place and for that credential, and a later login makes it stand again. A way does not stand while its credential, or one it derives from, is denied, and a session's word does not count while the finding it names is rejected. A login with no recorded credential gives a right only where a tool showed an administrator or a session said it.

A use stays open until an outcome of its credential on that host follows it, whoever records it. A session's word, `unseen` too, closes every use before it, whatever a tool shows later. A tool's refusal that puts a way in doubt leaves the use open, so that the session confirms it. A use on a range is answered by what the session's own job showed of a host in it, or by a word on the range. The planner, a starting session and the operator's Access page read the same rights, tries and open uses, so a recorded try is not listed as untried. Each marks a right of which a session claims more than a tool showed, with both strengths, and one in doubt, with the refusal.

An outcome with `basis='database'` holds what NetExec's databases relate, an account and a host it had access to. It is evidence that this was so at some time, not a timed attempt: it counts no attempt and gives no login time, so a try known from the databases alone reads with `count` 0 and `last_ts` empty. The right it shows never replaces an answer a tool printed, and gives nothing to a way that a session's refusal ended. Reading a relation that the ledger already holds records no new event.

Whoever runs the tool in the pod writes to its databases, and the operator may have run it by hand. So the end of a job records a relation only where its command names the host, by address, range or name. Any other is left out, because nothing in a relation says who made the login and its readers would take it for the run's. A login that the job's output shows is recorded from the output. The targets in a file the command names are not read, so such a login is known by the output alone.

A recorded password policy gives each realm's lockout threshold and observation window. The brief, the planner's chain lens, shared login intel and a question about logins read the same per-account count of refused logins seen in that window, by a tool's answers and the login check. Their times are when the harness read the answers, not when the logins were sent. An unknown policy is stated in the brief and gives no count.

Where a limit on logins holds, the logins themselves are counted before they are sent. A `login.try` event names a realm, how many logins each account of it is about to take, and the limit they are held to. The admission of the event counts again at the head it is written on, and refuses it past that limit. The count of an account takes these tries and its refused logins in their order: a refused login is the outcome of a try before it, and a try of its own where none before it is open. The access projection finds both by the account, so a count reads no other's, however many logins the run holds. Under a set limit every try of the last minutes counts. Under a lockout policy a pause as long as its window forgets those before it, as the directory does. What is counted and what passes is told in [`worker-tools.md`](worker-tools.md#the-login-guard).

The counts, the password policy a login is held to and the reserved accounts go by the host as the login named it, its address or a name the map gives that address. A record that joins an address to a machine therefore moves rights and no count.

How rows share test accounts, with their leases and login turns, is in [`tracks.md`](tracks.md#test-accounts).

*In the code:* `state/secret_gate.py`, `state/store.py` (`EventStore._gate_secrets`), `state/models.py` (`NO_GATE_KEYS`, `LoginTry`), `state/leases.py`, `state/fold/leases.py` (`_approval_refusal`), `state/fold/findings.py` (`_cred_set_admit`), `coordinator/gates.py` (`_approve_creds`), `coordinator/startup.py` (`install_provided_creds`), `mcp/credguard.py`,
`coordinator/preflight.py` (`_settle`), `state/access.py` (`held`, `tried`, `unanswered`, `counted`), `state/fold/leases.py` (`p_access`, `p_access_uses`, `p_access_tries`).

### Footholds

A **foothold** is one thing the run holds: a host, a place on it and a level. The host is the machine, whichever of its addresses a record named. The place is the machine itself or one service of it. Three levels are those of a right, which an account holds: it administers, it runs commands, it logs in. Two stand below any account: `reads`, data of the service, and `sends`, requests that leave from there. Two accounts with the same level at one place are one foothold that lists both.

What an account holds comes from the rights alone, so such a foothold begins and ends with them. `reads` and `sends` come from the chain link that reached them. The projection `footholds` adds what neither keeps: each place and level a record ever gave, with the account, the finding and the link it rests on, the row of the session and when it was first recorded. What that history holds and no standing foothold covers is shown as lost, with the reason: a session says it holds no more, its credential is denied, its finding was rejected, or its link was taken back. Administering a machine covers all there is on it, and at one place administering covers running commands, and that covers logging in. While the path to a host is down, every foothold on it is lost too, and is back with the path.

A level that only a session claims is marked as its word. The mark goes once a tool showed the level for one of the accounts, or once the finding it rests on is accepted, as long as the link that names the finding stands. A lost foothold is marked by the same rule. A tool's refusal alone puts a foothold in doubt and loses nothing.

Nothing opens by a foothold: the steps of a checklist ask for rights. The planner reads the list in the section `footholds` of its chain lens, a line a host. A session reads in its brief what is held on its own host and the last accesses that led there.

A login or a link is stamped as it is admitted with what it gives for the first time (`gained`): a foothold that none before it covered, and at one that is held a further account of a domain the directory holds. The stamp wakes the planner ([`sessions.md`](sessions.md#the-planners-session)). A record that was rejected or taken back counts for nothing there, so what it claimed is news when it comes true. An older ledger's records have no stamp.

*In the code:* `state/footholds.py` (`held`, `sorted_hosts`, `covers`, `news`), `state/fold/footholds.py` (`p_footholds`), `state/access.py` (`untried`), `state/obligations.py` (`left_on`), `state/views/planner.py` (`_foothold_rows`, `gained`, `goals_back`), `state/views/spawn.py` (`RowBrief.held`, `_way_rows`).

## Findings and leads

Findings and leads share a section and one series of numbers, `F-NNN`. The review state tells them apart. A row in state `lead` is a claim that still owes its proof. The other states, `pending`, `accept`, `revise` and `reject`, belong to findings.

A lead becomes a finding when a record with a checked proof matches its root cause or its fix site. Admission then gives that record the lead's id, and the fold turns the same row into a finding. A proof recorded under another id leaves the lead a lead, though it counts as answered.

Which row must work a lead is not stored but computed, by `facets.owing`: for example the lead's own row beside its host, or an audit surface of a repository. That row has the lead among its facets. How leads arrive, their limits and what they owe are in [`reviews.md`](reviews.md#leads).

*In the code:* `state/fold/findings.py` (`_lead_add_admit`, `_finding_add_admit`, `_proven`), `state/facets.py` (`owing`), `state/findings.py` (`LEAD`, `leads`).

## Chain links

A chain link tells how the run came from one thing it gained to the next. Each of its ends is one of three: an access, which is a [foothold](#footholds); a secret that was used, by its reference; or the effect a finding shows where it gives no access, by the finding's id. The start can also be the outside, or be left out. Code writes the texts `from` and `to` out of these fields, so equal ends have equal text. They identify the link together with the technique, `via`: recording the same three again updates it. A link names the credential that was used and the finding that makes it, where there is one. One that ends at an effect is made by that finding.

A start is something the ledger holds: a recorded secret or finding, or a foothold that a standing record gave the run, lost since or not. A stronger level at the place stands for a weaker one. Any other start is refused, with what the run holds on that host.

A link to a level that an account holds records that right in the same write, as the session's word, which rests on the link and on its finding. An end that names no account takes the one its credential is a way to, as an outcome does. An account that a flaw gave needs no credential, also where it only logs in, which `record_outcome` takes with a credential alone. Where a tool showed the account at that level, or the account holds more there, the link is recorded alone. A wrong link is taken back by its number, which records it as `failed`. The right its word gave ends with it, and what a tool showed stays.

A link whose finding awaits review waits with it. Acceptance makes the link count without another record; rejection or merge removes it from the path. A lead, a rejected finding and an unknown one are refused. Recorded again without a finding, a link keeps the one it had, and without `reaches` the targets it reached.

A link stands when it is `confirmed` or has no status, and the finding it names, if any, is accepted. The checklist step that asks how an account was gained is closed by a standing, `confirmed` link that ends where that account runs commands on the row's machine, whichever row recorded it. Reports and the debrief leave waiting links out; the operator's pages say that a finding waits for its review. All readers retain each link's original number. In an older ledger the two ends are free texts, a link may be a `hypothesis`, and it may name the facet it settles. Such links are listed as they are and join nothing.

While a result goal is unmet, the reply to a link that reaches a foothold nobody held names the goals of the session's target and of the engagement, and the session looks for them before it goes on. Rights on other targets are the planner's: a link names in `reaches` the targets, the range or the `*.` name they cover. The planner's next turn lists those with an open goal, that of a lead's row or a surface among them, and the planner picks which are looked at.

*In the code:* `state/chain_links.py` (`ended`, `crossed`), `state/footholds.py` (`link_refusal`), `state/goals.py` (`unmet_results`, `open_targets`), `mcp/tools_ledger.py` (`_link_tool`, `_ended`), `state/fold/findings.py` (`_chainlink_admit`, `_chainlink`), `state/facets.py` (`_links`).

### Ways

A **way** is the steps that led to something the run gained, back to the outside or to a start that nobody knows. A step is a foothold that none before it covered, a secret that was used, or an effect. Most starts stand in records that exist, so a session types a link only for what no other record tells. Code reads them in this order, and the first that is there holds:

| Step into | Start | Told by |
|---|---|---|
| a foothold or an effect | the start of its link | the link |
| | the credential of the link, or of the foothold's first login | that record |
| | the strongest foothold then held on the host where its tunnel stands | worked out |
| a secret | the start of the link that ends at it | the link |
| | the outside, for one the client gave | its record |
| | the credential it derives from, such as the hash of a cracked password | its record |
| | the finding whose proof is the file of the secret | both records |
| | the start of the first link that used it, where that is on the host it was found on, else the strongest foothold then held there | worked out |

The strongest foothold of a host is one on the machine before one on a service of it, and then by its level. The tunnel comes before a secret whose own start is unknown. Four rules keep one thing one step. A finding that a right or a link names is the foothold, or the end, that it proves. A token or a ticket made from a credential of the same user is that credential. Beside a start that a link records, a secret is a step only where its own start is known. A finding that shows nothing but the login with a secret is no start of that secret.

A start that code works out is read at the position of the record, so nothing gained later changes it. It stands in no record, and every reader says that it was worked out.

*In the code:* `state/footholds.py` (`Ways`, `legs`), `state/fold/footholds.py` (`p_footholds_creds`).

### Ends

An **end** is what a way leads to, and nobody types one. The ends are the goals that were met, the newest first, and below them the steps whose accepted finding of high or critical severity is demonstrated. A goal is joined to its step through the results its declaration names: by the finding that documents a result or, where none does, as with a flag that was read, by the strongest foothold the run then held on that host, which counts as worked out. A goal met by the operator's word alone stands without a way. Where the step a goal was reached at also shows such an effect, the goal is the one end there and names the severity and the finding; an effect before or after that step keeps an end of its own. To administer a machine is a step like any other.

At most 12 ends with 24 steps are told. Steps that several ways share are told once, the middle of a way that does not fit is folded, and what is left out is counted. Intel ([`web.md`](web.md#the-chain-page)), the client's report, the ledger document and the debrief tell the same ways.

*In the code:* `state/paths.py` (`paths`, `ways`, `told`, `STEPS_MAX`, `ENDS_MAX`).

## Cleanup items and fixtures

A cleanup item is something a run left on a target, or registered before changing it there, that has to be removed or undone. It belongs to the row that recorded it, and names the target it stands on when that is another one. It is owed while its status is `open` or `unresolved`. The operator can waive it, and a worker can still record a waived item as resolved.

A fixture is a cleanup item registered before the object existed, so the ledger can show that the run made it. Its id, `fx-N`, says so, and no other item gets such an id. What it is and where it is stay as registered, and only its status and note change.

The ledger guards removals. A worker changes only items of its own row. It may record a fixture as resolved, or a loose end that is no artifact. Any other artifact needs an approved `destructive` gate first, whose decision the coordinator writes on the item. A fixture built with what a finding proves needs that finding's `capability` approved.

How a handler works with these rules is in [`worker-tools.md`](worker-tools.md#fixtures-and-removals).

*In the code:* `state/fold/gates.py` (`_cleanup_add_admit`, `_cleanup_set_worker`, `_cleanup_waive_admit`), `state/fold/fixtures.py`, `state/fixtures.py` (`removal_refusal`), `state/capability.py`.

## Settings, knobs and closed sets

`engagement.yaml` is the source of the scope and the settings, and the ledger records them. A command that changes one writes both under the file's lock: the ledger first, then the file, so a refused change alters neither. A hand edit of the file is read at the next pass and recorded in the same way before it applies.

A setting changed during a run needs no restart. The coordinator reads `engagement.yaml` and `harness.yaml` at each pass. A file that does not validate, or with which the run could not go on, leaves the old values in force. A running session decides by the new mode, scope, rules of engagement and `pod.extra_allow` from its next call. The pod's gateway follows a change of `pod.gateway` between `record` and `enforce`, of `pod.gateway_tls`, `pod.gateway_unopened` and the VPN within seconds. Four settings wait: `pod.memory` for the next `magi pod up`, other `pod.` settings for the next container, `tracks` for repositories not yet scouted, and `admission` for rows not yet split.

A **knob**, a limit of the run such as `max_concurrent_handlers`, is defined once in `config/defaults.py`, with its type, minimum, default and meaning. The value in force is the engagement's, else that of `harness.yaml`, else the default. A limit of a row, such as its 12 attempts, is no knob: the control row holds it for the folds that read it, and a ledger whose log records another value goes on with that one, so that its rows equal their replay. The engagement may also set a role's `binding` and `fallback`, which replace those of `harness.yaml`.

A closed set, such as the gate kinds or the coverage states, is defined in one Python type. The columns of the snapshot name that type, and a write with another value is refused.

*In the code:* `engagement/loader.py` (`edit_engagement`, `sync_ledger`), `engagement/settings.py` (`SPECS`, `LIVE`), `config/defaults.py` (`BUDGETS`, `COORDINATOR_KEYS`), `state/knobs.py`, `coordinator/loop.py` (`Coordinator.refresh_cfg`, `reload_engagement`), `state/receipts.py`, `state/fold/control.py` (`snapshot_cell`).

*Read next:* [`worker-tools.md`](worker-tools.md), [`sessions.md`](sessions.md).
