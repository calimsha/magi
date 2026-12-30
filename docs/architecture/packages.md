# Packages and the dependency order

MAGI is a coordinator that drives confined workers and records what they do in one ledger. The code is `src/magi`: packages that import each other in one fixed order, which a test enforces, beside a few modules that every package may use.

## Principles

The harness owns the loop. The coordinator is deterministic code: it decides which target gets a session, on which binding, and when to stop. It takes the objective of a stage from the ledger, where the planner or the last hand-back wrote it, else from the kind of work's default. A model acts only inside a session, or in the calls without tools that read the brief. A handler can ask for a helper, which the coordinator books within its caps or refuses. No model decides a gate.

The ledger is the truth of an engagement's state. Every change of it is an event, and replaying the events reproduces the snapshot, so a crash, a restart or a change of binding loses nothing the ledger holds. Three things live beside it. `engagement.yaml` is the source of the scope and the settings, and the ledger records its changes. The run tables, in the same file as the ledger, hold sessions, usage and calls, and no events. The planner's thread, the transcripts and the bulk artifacts are files of the engagement directory.

Workers are confined. A worker acts only through MAGI's tools, and its commands run in the engagement's pod, its Exegol container, or, on what was taken from a target, in a side container without a network. The destinations a command names first pass the scope check, the rule that decides which hosts a worker may contact ([`scope.md`](scope.md)). Three cases stand outside that check. An OSINT engagement contacts no target, so its sessions have no scope check and its gates cover what little is active. A cve session's `advisory_fetch` reads a public advisory host, which a scope exclusion still refuses. And the harness itself, not the pod, runs the few pipelines that only ask third parties.

*In the code:* `engagement/profile.py` (`WorkProfile.contact`), `exec/scope.py` (`ScopeCheck.from_engagement`), `mcp/tools_cve.py` (`advisory_url`), `mcp/worker.py` (`WorkerContext.read_only_advisory`, `WorkerContext.scope_checked`), `exec/fetchers.py`.

## Processes of a run

In a run, the coordinator and the hub that serves the workers' tools share one process. The operator reaches it through the `magi` CLI or magi-web. Both start runs, and both record the operator's commands and gate decisions in the ledger as requests, which the coordinator applies ([`operator.md`](operator.md#live-commands)). Settings go to `engagement.yaml`, and notes straight to the ledger.

What a container cannot do for itself, the host agent does on the host: creating and removing a pod through the Exegol wrapper, running compose, upgrading the wrapper and installing tools. magi-web starts and stops an existing pod through Docker, but for the start of one behind a gateway, which it leaves to the host agent. The CLI on the host creates and removes pods itself and asks the agent for the rest.

```mermaid
flowchart LR
    subgraph CORE["coordinator process: magi-core, or the host under magi run"]
        CO["coordinator"] <-->|"apply · snapshot"| LED[("ledger<br/>magi.db")]
        HUB["worker MCP hub"] -->|"record_* · gate_request"| LED
    end
    OP([operator]) --> UI["magi CLI · magi-web<br/>registry commands"]
    UI -->|"start · live commands"| CO
    UI -->|"decisions · settings · journal entries"| LED
    UI -->|"magi-web: pods up/remove · compose · tool installs"| AG["host agent<br/>(host)"]
    CO -->|"docker exec -i: pi --mode rpc"| RUN["magi-runner-pi<br/>one pi session per worker"]
    RUN -->|"MCP over HTTP<br/>mcp__magi__* only"| HUB
    HUB -->|"docker exec: jobs · files<br/>tmux · display"| POD["pod<br/>the engagement's Exegol container"]
    AG -->|"Exegol wrapper"| POD
    CO -.->|"tool installs (host magi run)"| AG
```

In the stack, magi-web starts a run inside the magi-core container, which `MAGI_RUN_CONTAINER` names, so a rebuild of the web never kills a run. A `magi web` on the host starts it as a process of its own, which outlives the web as well. The process that answers the operator while no run does, `magi turns`, starts in the same place.

Each worker session gets its own hub, built with the session's context and listening on a port the operating system picks. The runner, pi ([ADR-0001](../adr/0001-pi-single-runner.md)), reaches its model provider and this hub. It never reaches the pod or the Docker API: the hub performs every action for it. In the stack its network has no route out and holds only magi-core and a small proxy. The proxy tunnels to port 443 of a public host given by name, passes what goes to the one model server of the operator's own network that `MAGI_LOCAL_MODEL` names, and logs each connection. magi-web and the host agent are on another network, which the runner is not on. Two hubs are served outside a run's process, in magi-core like a run's: that of a planner's turn which `magi turns` runs, and those of the model test, `magi runtime conform`. A process on the host has its hub listen on the host's own address on the runner's network.

A worker's session directory on its runner has a single layout, `/home/runner/work/<worker>`, and the runtime creates it before the runner's `setup` runs.

*In the code:* `compose.yaml`, `docker/runner-proxy/squid.conf`, `mcp/hub.py` (`WorkerHub`, `running`), `runtime/worker_run.py` (`served`), `runtime/plumbing.py` (`worker_dir`), `runtime/runner_access.py` (`WORK_ROOT`), `commands/runs.py` (`RunManager`), `agent.py`.

## Package order

A package of `src/magi` imports only packages to its left in this order. That includes an import made inside a function, and packages on one layer import none of each other:

`config` → `state` → `engagement` → {`exec`, `pods`, `skills`, `ingest`} → `mcp` → `runtime` → `coordinator` → `commands` → `agent` → `web` → `cli`

Eight leaf modules sit outside the order. Every layer may import a leaf, and a leaf imports no package. They are the readers of addresses and of YAML, the clock, the file write and lock, the redactor, the failed-login throttle, the allowlist of the Exegol wrapper's flags and the stop signal of a tool call.

An import that goes against the order passes only when the test's allow-list names it, as a pair of modules with the rule that permits it. The test also fails when a listed pair is no longer an import, so the list cannot go stale. Four pairs stand:

- The settings resolver of `engagement` imports the host-safety check of `pods`, so that one check refuses a pod value that would reach the host.
- The pod manager and the gateway of `pods` import the container wrapper of `exec`, the only one there is, and the reader of what a gateway says.
- The hub of `mcp` imports the base of `runtime`, whose error a hub that cannot listen raises.
- The store of `state` imports the engagement loader, to ask whether the target owner gates secrets.

*In the code:* `tests/test_layering.py` (`LAYERS`, `LEAVES`, `ALLOWED`, `test_no_package_imports_one_above_it`, `test_every_allowed_edge_still_exists`, `test_close_out_imports_first_in_a_fresh_interpreter`).

## What each package holds

Each decision has one home, the module whose docstring names it. A second reading of the decision at a call site is a duplicate to remove. The home is the lowest layer that needs the decision, or a leaf when every layer does, and each caller adds only the rules of its own layer. What a scope entry covers, for example, is decided in `addresses.entry_term`, and the scope check and the ledger both start from its answer. When a lower layer comes to need a decision held above it, the decision moves down and the upper caller asks it there.

What a person writes or lists is content and stands in `content/`: the texts, the tables, the word lists and the steps of a scan. A program is code and stands in `src/magi`, also where the harness only hands it to the pod for a step to run (`exec/programs/`).

| Package | What it holds |
|---|---|
| leaves | One reading each of an address, a hostname and a YAML file; one secret detector and redactor; one UTC stamp; one private and atomic file write, and one bounded file lock; one failed-login throttle, shared by the web and the host agent; one allowlist of the wrapper's flags; the flag by which a tool call learns that it was stopped. |
| `config` | The default of every optional `harness.yaml` key, in the one table the settings pages show too; the file's schema and its editing; the one reading of a type into the control a form gives it with; the locations of the checkout, the content and the engagements root; the names of the stack's containers; the reader of the content's tables of rows. |
| `state` | The ledger: the store, which is the only write path of events, the folds, the admission hooks of each kind and the projections; the run tables; the text lenses of the snapshot; and the pure readers every layer shares, one module per question, such as a gate's standing, a row's leases or what a scope exclusion says. |
| `engagement` | `engagement.yaml` with its settings, read and edited in one place ([ADR-0007](../adr/0007-engagement-yaml-is-the-scope-and-settings-source.md)); the kind of work and the target owner, two models with no safety key in common ([ADR-0051](../adr/0051-an-engagement-is-a-kind-of-work-for-a-target-owner.md)); the engagement directory and the test of whether a run is live; the set of documents a kind of work delivers, and the renderer of those that are views of the ledger ([ADR-0024](../adr/0024-a-deliverable-is-a-view.md)); the planner's thread; the artifacts. |
| `exec` | The only path into a pod for workers, and the scope check. One reader extracts the destinations of a command line, shell text is read through its lexer alone, and what is particular to a tool is a YAML row in `extract/specs/`. A container is called by its name. |
| `pods` | The pod's life: its creation, start, stop and removal, its gateway, and the one check of the values that could reach the host. The tool manifest with the reader of its install script and of the tools' upstreams; what a code audit's repository requires. |
| `skills` | The skill content as workers read it: the index, the search, a skill with its references, the checklists and the topics of a lead. |
| `ingest` | The parsers of tool output, in one registry with one way in. A parser is pure and yields only observations, and a parse that yields any other kind is refused whole ([ADR-0011](../adr/0011-tool-output-is-parsed-into-observations-at-call-end.md)). The artifact kinds have a registry of their own beside it (`artifacts.py`). |
| `mcp` | The worker tools. `registry.py` declares each tool once, with the roles and rows it is served to. Every record a tool makes goes through `recording.py`, and the guards that read what a call sends sit beside the tools. |
| `runtime` | A session from its preflight to its write-back: `Runtime` runs a worker's session or a one-shot call, and its turns, its context limits, its prompt, its ending, the health of a binding and the pi driver have a module each. Also the model test and the care of the runners: updates, prune and the guard that protects live work. |
| `coordinator` | The deterministic loop. `loop.py` names the flows it runs, and each flow has its module. Sessions and other background work of a pass are entries of one table (`reconcile.py`). A gate is raised through the builder of its kind (`gate_kinds.py`), and the planner's directives are one table (`directives.py`). |
| `commands` | The registry of the operator's commands and the executor that checks, runs and audits one ([`operator.md`](operator.md#operator-commands)). |
| `agent` | The host agent, a small HTTP service for what the containers cannot do themselves ([`host-agent.md`](host-agent.md)). |
| `web` | The Vue client and the JSON API it reads ([`web.md`](web.md)). |
| `cli` | The `magi` command line: its own commands, and one `magi <command>` generated for each registry command. |




