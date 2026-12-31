# What still grows with an engagement

This is the list of what the harness still computes from the whole of something, on a trigger that comes often, when only a part of it changed. A row is a known cost and no bug: it says what is walked, when, and what makes it grow. The gate of this directory allows such a cost while it is linear, or sees it in none of its counts ([`tooling.md`](../../docs/architecture/tooling.md#repository-checks)). The mechanism that keeps such work off the hot paths, the projections and the change feed, is described in [`ledger.md`](../../docs/architecture/ledger.md#projections) and decided in [ADR-0034](../../docs/adr/0034-derived-data-is-a-projection-maintained-by-the-write-path.md).

A row leaves this page with the change that removes its cost, and its name is not used again. Paths are from `src/magi/`.

## When an event is written

These run inside the write transaction, while the writes of every other session wait.

| Row | What is walked | Where | When | Grows with |
|---|---|---|---|---|
| M9 | The list of credentials is copied and searched in Python | `state/fold/findings.py` (the `cred.set` fold), `state/store.py` (`_Fork`) | each `cred.set` | credentials |
| R3 | Every finding, to find those on the same host and the next free id; for a host that no scope entry is written as, the scope entries too | `state/fold/findings.py` (`on_host`, `_next_finding_id`), `state/tracks.py` (`code_of`) | each `finding.add` | findings, scope entries |
| R4 | Every object and membership of the domain is indexed again, validated and written | `state/fold/directory.py`, `state/db.py` (`_write_section`) | each `directory.upsert` | the domain's objects and memberships |
| R14 | The coverage list is searched once per item of the event | `state/fold/coverage.py` (`_seed`), `state/fold/scope.py` (`_decompose`) | the seeding, each decomposition | items × rows |
| R29 | Every step of every row, to number those a new audit surface opens with; the number of any other step is kept | `state/fold/coverage.py` (`_tracks`), `state/facets.py` (`highest`) | each `coverage.tracks` | rows, steps |

M9 and R14 share a cause: a fold works on a plain copy of each section it touches, which has none of the indexes the lent snapshot keeps.

## While a run works

| Row | What is walked | Where | When | Grows with |
|---|---|---|---|---|
| R5 | Every finding and instance id, before and after the call, to tell whether it added evidence | `mcp/recording.py`, `state/store.py` (`evidence`) | a `record_*` call that can add evidence to a finding; an ingest reads only the rows its events name | findings, instances |
| R7 | Every host and component of the map: for a whole placement, to place one name, and to list the members of a range that is split | `coordinator/targets.py` (`place`, `_members`), `state/rows.py` (`placement`) | a change of the scope, its rules or a setting; each name placed; each decomposition. A host that changed is placed from its neighbourhood alone, unless that is too large | map hosts |
| R9 | Every map host with its latest facts | `mcp/autoingest.py` (`_HostRows._read`) | each ended job and each `ingest_file` that holds a host | map hosts and their facts |
| R25 | Every way an account logged in anywhere, to put the rows on whose host a right stands first, and to list what each credential opens and where it was not tried | `state/access.py` (`held`, `tried`) | the first ranking after a login, an approval, a finding or a new host's name; each read of the planner's lens and of the Intel tab | logins |
| R26 | Every way an account of one domain logged in, to find those the steps of its controller are about | `state/access.py` (`held`) | the checklist scan after a login of an account of that domain | the domain's logins |
| R27 | The ways of a domain whose accounts a condition of a dead end names with no host | `state/waits.py` (`due`), `state/access.py` (`held`) | the pass after a new dead end or a change of that domain's names, and the whole pass | the domain's logins |
| R28 | Every condition that waits for a right, a port or the scope, to find those that a record can have met | `state/waits.py` (`_concerned`) | the pass after a login, an approval, a review, a map write or a change of the scope | conditions of dead ends |
| R12 | The planner's thread file is parsed whole | `engagement/threads.py` (`records`) | each read of the thread, the allocation's look for a stage's card among them | the thread's records |
| R13 | The `sessions` table, which has no index by row, is counted | `state/runs.py` (`helper_count`) | choosing a row's first stage, sending its scout, and for each range or wildcard not split yet at each tick | sessions |
| R16 | The findings and instances, once per audience and again at each step | `engagement/render/__init__.py` (`documents`), `coordinator/closeout.py` | each round of close-out | findings, instances |
| R19 | The repository is walked and read again for every page | `mcp/census.py` (`served`) | each page of a `gate_census` | the repository's files |

## When the web reads

| Row | What is walked | Where | When | Grows with |
|---|---|---|---|---|
| R11 | Every finding is ranked, grouped and searched, and the page is cut afterwards; a text search can read every instance too | `web/tabs/findings.py` (`_findings_list`) | each read of the findings list not answered 304 | findings, instances |
| R17 | Every engagement's ledger is opened, and Docker is asked for each pod | `web/viewmodels.py` (`engagements_rows`) | each read of the engagements index | engagements |
| R23 | Every target's row is built, to name the live workers' rows | `web/console.py` (`run_view`) | each read of the Overview not answered 304 | coverage rows |
| R24 | A node is made for every host, credential and finding, to find those a text names | `web/chain_graph.py` (`find`) | each search in the chain's node picker | hosts, credentials, findings |

## Which come first

An engagement on a wide external surface grows in map hosts, by the thousands, and keeps few rows, credentials and findings. It meets R7 and R9 first. A long internal engagement grows in credentials, findings and directory objects, and meets M9, R3, R4 and R5.

A cost is removed by the means that already exist, before a new one is made: a projection that the write path keeps, an index kept with the lent section, a memo over the sections read (`EventStore.memo`), or a step of the pass that declares what it reads.

*In the code:* `state/fold/projection.py`, `state/frozen.py` (`rows_by`), `state/store.py` (`EventStore.memo`), `coordinator/passes.py` (`Declared`).
