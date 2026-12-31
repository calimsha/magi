# Roles

A worker session plays one role for its whole life. The role decides which tools the session is served, which prompt it reads and what it may record in the ledger. There are nine: the handler works one row of the coverage; the scout, the generator, the screen helper and the cve helper do narrower work for it, and a scout also maps some rows before any handler; the reviewer judges findings and documents; the reporter writes the documents at close-out; the planner directs the run; and the probe serves the conformance check of a binding.

## What each role is served

| Role | Started by | What it does | What it records |
|---|---|---|---|
| handler | the coordinator, for a stage of a row | tests the row, starts helpers, asks for gates | through every record tool but the reporter's two |
| scout | the coordinator, or a handler | maps a target | the map, the inventory, leads, answers to its row's recon steps; on a host the operator picked, findings and dead ends too |
| generator | a handler | builds one payload, proof of concept or analyser model | the map, the inventory, leads |
| screen | a handler | drives a graphical session on the pod's display | the map, the inventory, credentials, leads |
| cve | a handler, or the coordinator | looks a product's known vulnerabilities up and vets their exploit code | the map, the inventory, leads |
| reviewer | the coordinator | judges drafts, a row's coverage verdict or a document | nothing itself: the coordinator records its verdicts |
| reporter | the coordinator, at close-out | writes one document, or the report text of the rendered ones | the report text; a document it writes is a file in the pod |
| planner | the coordinator, or a `magi turns` process while no run is live | reads the ledger, answers the operator, directs the rows | its directives, its picture, its status for the operator and its proposals |
| probe | the conformance check | calls the one tool its check needs | nothing |

One table in the code declares every tool with the roles and the kinds of row it serves, and one function reads a session's tools from it; [`worker-tools.md`](worker-tools.md#the-registry) lists them. The shell is served to the handler, the scout, the generator and the reviewer, who checks a claim with it; no other role runs a command of its own. The role alone does not settle the set. A session on a repository or on one of its audit surfaces is not served the tools made for a live target, such as a pane, a listener or an account lease; it keeps the shell, whose commands pass the scope checks. The scout of a host the operator picked may record findings and dead ends and starts no pipeline. A reporter session is served the two report text tools only when that text is its task. A planner turn is served the directives only when the run's coordinator runs it.

Every role but the probe has a system prompt, built from the shared rules in `content/rules/core.md` and from the role's own file in `content/roles/`. A marker in either file can keep a section, or a part of one, for some sessions: those of a role, of a kind of work, of a kind of row or of a scout's assignment, for instance. Text without a marker goes to every session that reads the file. [`stages.md`](stages.md#stages-and-sessions) says how a prompt and a first message are put together.

A scout has exactly one assignment: a list or range of hosts, a repository, a host the operator picked, or a task a handler gave it. The first three are the coordinator's, which reads the assignment from what the row is. Any other row has no scout of its own, and its first session is its handler's ([`stages.md`](stages.md#the-scout), [`tracks.md`](tracks.md#a-picked-host)).

The planner works in two ways. The brief intake reads the operator's brief in calls with no tools ([`run.md`](run.md#from-start-to-the-first-worker)). The planner's session is a conversation that lasts the engagement, one turn at a time ([`sessions.md`](sessions.md#the-planners-session)). Once the brief is read, it is the only session that has it whole, and every other role reads what [concerns it](run.md#what-the-sessions-are-told-of-the-brief) in the rules of engagement and the standing orders. A handler that lacks something of the brief asks the planner, and any other session says so in its hand-back.

*In the code:* `config/schema.py` (`ROLES`), `mcp/registry.py` (`TOOLS`, `served`), `runtime/prompt.py` (`text_for`), `coordinator/seeding.py` (`_assignment`), `state/fold/registry.py` (`worker_kind`, `planner_kind`), `content/roles/`, `content/rules/core.md`.

## Helpers

A helper is a session that does one task for a row's handler: a scout, a generator, a screen or a cve helper. The handler books it with `spawn_helper`, goes on with its own work, and collects the result with `helper_wait`. That call waits up to `max_seconds` (300 by default); if the helper still runs after that it says so, and the handler calls again.

The booking is a ledger event, `helper.spawn`, and everything after it is read from that record. The handler's call writes it, for its own row only, and answers with the helper's id or with the reason it was refused. The coordinator's next pass starts the session on the chain of the helper's role. When the work is over the coordinator writes `helper.return`, with how it ended, the hand-back's summary or the session's last words, and what the helper's sessions recorded. `helper_wait` only reads the ledger, so it answers the same after a restart. A run that ends closes the bookings still running: a later handler reads that the helper was cut and what it had recorded.

Two limits are checked as the booking is written. A row holds at most 2 helpers at a time, and one handler session may book 12 in all. A helper that never started, or that ended because its model refused, failed or answered nothing, does not count toward the second. The coordinator's own bookings count toward neither. One more limit is per host: a single screen helper at a time holds a host's graphical session, whichever row booked it.

A booking is also refused when the run would start no helper, because it is stopping, for instance, or its rules of engagement are closed, or `roe.depth` is `recon`, and when the role's chain has no usable binding.

*In the code:* `coordinator/helpers.py` (`refusal`, `start_booked`, `_ended`, `cut`), `mcp/tools_ledger.py` (`spawn_helper`, `helper_wait`), `state/fold/helpers.py` (the limits), `state/helpers.py` (`charged`, `told`), `coordinator/admission.py` (`refusal`).

## Tool requests

A handler that needs a tool the pod lacks asks for it with `tool_request`, giving a reason and exactly one of three things: `tool`, an id of the manifest `content/tools.yaml`; `packages`, up to 20 Debian package names; or, on a code audit, `project`, a requirements file or `pyproject.toml` of the audited repository, whose Python dependencies are installed into a virtual environment. [`provisioning.md`](../provisioning.md#installs-a-worker-asks-for) says what each accepts and where it is installed.

The request opens an `operator` gate of kind `tool`. The `installs` setting, `roe.installs` or else the target owner's, decides whether the operator answers it or the gate policy approves it. The host agent then runs the install while the coordinator's passes go on, and the gate is decided only once the install has ended. The handler's call waits for the answer as any gate request does, and a longer install parks the session, which resumes with the outcome: what was installed and where, or why nothing was ([`gates.md`](gates.md)). A failed install is not tried again under the same gate.

On a code audit the coordinator asks for the language toolchains itself. When a repository's map names a language, the manifest entry that lists this language is requested through the same kind of gate, and the repository's handler stages, but for the cleanup, wait until it is decided. A toolchain the pod already holds is not requested. After a denial or a failure the stages start without the toolchain.

*In the code:* `mcp/tools_ledger.py` (`tool_request`), `pods/provisioning.py` (`request_gate`), `pods/requirements.py` (`read_project`), `coordinator/installs.py` (`wanted`, `start_install`, `toolchains`), `coordinator/gate_kinds.py` (`_decide_tool`, `toolchain_gate`), `coordinator/stages.py` (`ask_toolchains`).

## The cve helper

The cve helper takes a product and its version and records the known vulnerabilities that apply as CVE facts on the map. Where public exploit code exists it leaves a vetted copy in a quarantine of the pod ([`worker-tools.md`](worker-tools.md#the-poc-guards)).

A handler can book a cve helper like any other. Most lookups are the coordinator's own. A checklist step that asks for a product to be looked up opens on each row that runs the product, and the coordinator books one helper for the product, not one for each row. It books on the first of those rows that can start one, only while the run is working toward its goals, and nobody waits for the result. The product counts as looked up when the helper hands back and names it in `researched`; that closes the step on every row, in later runs of the engagement too. A lookup that ends without naming it is repeated once.

The CVE facts with exploit code are then copied to the map of the other hosts that run the product and whose rows asked about it, so those hosts need no session of their own ([ADR-0053](../adr/0053-a-products-cves-are-what-its-lookups-sessions-recorded.md)).

One host tries each of these CVEs first: the one the lookup was booked on, or the next in coverage order that runs the product when that host cannot. On a host, one row makes the try: a row that already tried it, else the host's own row, else the row of one of its leads. If the CVE is proved there, every other host that runs the product and has settled nothing about it owes a check of its own, and a closed host row can reopen for it. If it is not, the other hosts are left alone, and the debrief and the report name them as not tested. A host runs the product while its map holds it: one whose port closed or whose version changed after the lookup keeps its answered step, but it is not named as untested, owes no check after a proof elsewhere and tries a CVE first only when no host that runs the product can. It counts again once the map shows the product again. A CVE that a host's own session recorded, rather than a product lookup, is that host's to try whatever the others show.

*In the code:* `coordinator/helpers.py` (`cve_brief`, `book_research`, `_listed_cves`), `state/helpers.py` (`Lookup`), `state/cve_tries.py` (`tries`, `reopens`, `untested`), `state/products.py` (`run_by`), `mcp/tools_cve.py`, `mcp/pocguard.py` (`write_target`), `engagement/pochashes.py`.

## The CVE stage

The CVE stage is the handler stage in which a row tries the CVEs it owes. Nothing queues it. Each pass derives it from the ledger for a row that has run a stage of its own and has no other planned, while the run is working toward its goals; [`stages.md`](stages.md#where-a-stage-comes-from) gives its place among the other stages. It lists every CVE that is the row's to try by the rule above, whose `exploit` is `poc` or `weaponized`, and that no row of the host has settled yet, the weaponized ones first.

Each attempt of the stage names the CVE as its facet and in `cve`, so that the attempt cap per facet holds for each CVE. A repository and its audit surfaces have no CVE stage: there a known vulnerability is a finding of the surface that found it. A red team leaves the stage out of its order and has none either.

*In the code:* `coordinator/stages.py` (`cve_stage`), `coordinator/owed.py` (`untried_cves`, `Read.cves`).

*Read next:* [`gates.md`](gates.md), [`host-agent.md`](host-agent.md), [`worker-tools.md`](worker-tools.md), [`provisioning.md`](../provisioning.md).
