# A host's rows and a repository's surfaces

One target can be too much for one worker at a time. A host with several leads, or a repository with several kinds of flaw to look for, is therefore split into rows that are worked side by side. This file says how such rows are made and closed, what they tell each other, which row is started next, and how rows share test accounts.

## Rows and tracks

The coverage has one row for each target, and a row is worked by one handler session at a time. A *track* is a row under another one, named `<parent row>#<slug>`. There are two kinds. On a host, a track works one lead. On a repository, a track audits one class of flaw or one part of the code, and is called an *audit surface*.

The two differ in what the parent does. A host's own row is worked too, beside its leads. A repository's row hands the audit over to its surfaces and runs only what concerns all of them, such as the consolidation ([`run.md`](run.md#consolidation)). The state of the target as a whole is computed from its rows whenever it is shown, and is not stored: one finding on any part makes it `finding`, and it counts as covered once every part is done.

A row for each mapped host of a network is not a track. Those hosts are targets of their own.

*In the code:* `state/tracks.py` (`ROW_KINDS`, `kind_of`, `is_track`, `rollup`, `parts`), `state/fold/coverage.py` (`child_refusal`).

## A host's rows

The host's own row holds everything the checklists ask about the host: its ports, products, accounts, credentials, domains and known vulnerabilities, whichever of its rows found them. A lead's row holds the lead and what its own sessions open.

The coordinator opens the row of a lead, and nobody else does. Each pass gives one to every lead of the host that still owes an answer and has none, so a lead that a session records is soon worked by another. It opens none while the host waits for its scout, while the operator has closed it or set it aside, or while the whole host is held. A hold that concerns only the host row's own stage, a stall for example, does not stop its leads.

The first stage of a lead's row is the lead itself: its claim, its place and what it rests on, with the skill pages of its topic. A lead on a service or a login whose place names an open port of the host by its number has the page of the service there instead, where there is one. The findings it came from add the pages of their topics, and a lead whose topic has no page takes the material of its host's first stage ([`stages.md`](stages.md#where-a-stage-comes-from)). The row closes once the lead has its answer, and it closes without a session when the lead is answered elsewhere before one started.

What the operator does to a host's row (hold, close, set aside, reopen) applies to the rows of its leads as well, except those already closed with an outcome, which he names one by one.

A closed host row reopens by itself when something new bears on it: a port, product, domain, credential or account of a domain it controls that none of its steps was about, a dead end whose condition is now met, or a vulnerability of one of its products that was proved on another host ([`roles.md`](roles.md#the-cve-helper)). It does not reopen when the operator closed it or set it aside.

When the scope entry of a host names its source code, the audit helps the live test. The brief of each of its rows lists the accepted findings of that repository, to be shown on the running application.

*In the code:* `state/tracks.py` (`lead_row`, `works_host`), `coordinator/seeding.py` (`lead_rows`), `coordinator/stages.py` (`_lead_stage`, `close_settled`), `skills/topics.py` (`Topic`, `joined`), `coordinator/live_commands.py` (`fan_out`), `coordinator/checklists.py` (`_reopening`), `state/reactions.py`.

## A picked host

In a run whose `roe.depth` is `recon` nothing is attacked, but leads are found. The operator can pick such leads with `lead settle`, to have them settled by looking alone. The pick creates one row for the host, named after a lead, that takes all its open leads. The host does not become a target by it, and only a scout works the row, never a handler.

The scout has to end each lead in one of three ways: a finding, when it holds; a dead end, when it does not; or a dead end with a condition, when only the client or a deeper test could tell. It may look but not attack. A request or a published check that sends a body waits until the operator has allowed it for that host. One that signs in, uploads or changes something is refused without asking him.

When the scout is done the row closes. It is covered when every lead has an answer, and set aside when one is left. It stays open when the operator holds it, when the scout waits for his answer, or when a lead was picked while it ran. Its findings are reviewed like any other, and a draft the reviewer sends back opens the row again for a scout, unless the operator set the row aside.

A pick is refused outside `recon`, once the operator has finished the engagement, once the run's goals are met unless one of them is to cover the scope, and for a host that is out of scope, closed for refusing the run, or only there to log in to.

*In the code:* `commands/ops.py` (`lead settle`), `state/fold/coverage.py` (`lead.pick`), `state/picks.py`, `coordinator/seeding.py` (`_lead_over`), `coordinator/targets.py` (`no_scout`), `mcp/tools_checks.py` (`ask`).

## Audit surfaces

A repository is audited in surfaces wherever the setting `tracks` is on; a flag hunt and an OSINT engagement leave it off. Its scout first maps the components. The coordinator then takes a census of the code, a count per file of places that do something dangerous and of places that check a permission, and opens a surface for each class of dangerous operation it found, up to 48. A repository in which no surface is to be opened is audited as a whole, on its own row.

Where the planner directs, the coordinator first gives it time to read the scout's result, 300 seconds at most. No surface opens while the repository is held or set aside.

Other surfaces are opened by hand, by the operator with `/open-surface` or by the planner where `coordinator.planner_directs` allows it, which it does not by default. They audit a module of the application, a hypothesis, or a condition that an accepted finding depends on. The surface of a module starts with one facet for each file that writes data without a visible permission check, 6 at most with the default attempt cap.

A surface is about code: its sessions are not served the tools made for a live target, such as a pane, a listener or an account lease. They do have the shell, and what they send with it passes the same scope checks as any command. A finding on it names the place to fix, a function or a route in a file, when the fix lands in one, and the harness checks that the file defines it ([`worker-tools.md`](worker-tools.md)).

*In the code:* `coordinator/seeding.py` (`settle_landings`, `landing_event`, `_censuses`), `coordinator/tracking.py`, `state/landing.py`, `state/tracks.py` (`SURFACES`, `is_surface`), `mcp/census.py`, `state/fold/coverage.py` (`_tracks_admit`).

## Shared intel

Rows of one target tell each other what they find. When a session of a lead's row or of an audit surface records a host fact, a component, a credential, a finding or a lead, the running sessions of the target's other rows read it with their next tool result, once, and never their own. At most six such lines come at a time, leads apart. A session that starts finds the findings and credentials of the other rows in its brief; a credential is given by its reference, never by its value.

What the host's own row records is not sent to its leads this way, except a lead. They read it in the map and in their brief.

A change on the target is told to every other row of it, whichever row made it: an object created, a service stopped, a setting switched. The text says that a symptom there may be the run's own doing and that undoing the change is its row's work. It is addressed to the target and not to a row, so a change made on a server from the row of another host reaches the server's sessions, by any name the map or the scope has for it. It starts no session that is parked, and one undone before it was read is left out. At most six are named at a time; the section `changes` of a brief lists those that stand, newest first and ten at most, and counts the rest.

*In the code:* `state/intel.py` (`intel_peers`, `shared_intel`, `changes`, `INTEL_MAX`), `state/inbox.py` (`item`), `state/rows.py` (`same_target`).

## Handlers on one host

A live host is worked by at most `budgets.max_handlers_per_host` handlers at once (6), so that parallel rows do not overload it or disturb each other. The rows of a repository have no such limit. All handlers of the run together stay under `budgets.max_concurrent_handlers` (8).

*In the code:* `state/tracks.py` (`admits`, `handler_host`, `live_by_host`), `coordinator/stages.py` (`allocate`).

## Which row goes next

When a handler slot is free, the coordinator first starts the repair of a lost tunnel that rows wait for, if one is owed, and else the first row of a ranked list. A row is not in the list when it is done or already running, when its host has no slot left, when it waits for a test account, a login session, a port or a decision, or when the tunnel it is worked through is down ([`stages.md`](stages.md#a-row-whose-tunnel-is-down)).

The list is sorted mainly by these questions, the first that tells two rows apart deciding:

1. Did a model refuse the row's work? Such a row comes last.
2. Did the operator give the row priority?
3. What would its next stage be about? A row that nobody has worked goes before any lead, in every kind of work; the row of a lead counts as that lead. Once a row's first stage is over, the order is the kind of work's: a flag hunt and a red team take leads before every other step, the other kinds take the steps of the recon and the foothold before them. The final sweep comes late. Among rows whose next stage is of one kind, a row that was reopened comes early, and so does one on whose host the run holds a [right](ledger.md#credentials-and-accounts), before one with a credential still to try there. A login that worked is enough for that, whoever says it.
4. How many tracks of the same host stand before it? This lets every host have its first track before any has a second.
5. Which one stands first in the planner's queue? The queue lapses once 8 stages have begun, in fresh sessions or resumed ones, and with the planner's next turn.
6. Which one has used fewer attempts, and which was created first?

A host's tracks that no session has worked, that were reopened or whose wait is over go before that host's half-finished ones, unless the operator gave one of those priority. So the leads of a host are all started before one of them is taken up a second time.

*In the code:* `state/allocation.py` (`rank`, `_tier`, `_lift`, `queued`), `coordinator/stages.py` (`allocate`), `state/fold/queue.py`.

## Test accounts

A test account is an account with a password or a hash that the client provided, or that a worker created and the operator accepted as one. How rows may use it at the same time is its *sharing*:

| Sharing | Who may use it |
|---|---|
| `shared` | every row, at any time |
| `single-session` | every row, through one recorded login session; a row that has to log in again takes a short turn, the login turn, so that two do not at once |
| `exclusive` | one row at a time, which holds a lease, with every session of it; the value when nothing was recorded |

An account that a worker created belongs to that worker's row alone until the row gives it to the others.

The rule is enforced where a command is checked: a command line that uses an account the row may not use now is refused, and the refusal says what to do. A handler takes a free exclusive account, or the login turn of a single-session one, with `lease_account`; it holds two exclusive accounts at most. The ledger decides the claim as it is written, so of two rows that ask at once one is refused. The lease ends when the session does, and a login turn already when the login session, new or still alive, is recorded with `record_cred`. A parked session keeps both for 15 minutes from its gate's opening, so that a quick answer finds the row as it was.

A row that needs an account another holds hands back with `waiting_for: account`. It then takes no slot and opens no gate, and it is started once enough accounts of the host are free, which are leased to it with the start. In the meantime, a session that is already running may take a freed account first.

An account can become exclusive while others use it, because a test would disturb them: a handler asks for that at the gate `account-exclusive`. The rows that had a session on that host are then put on a waiting list, the *drain*, and nobody gets the account before each of them has ended its sessions and its jobs. The old login sessions are not used again; the row that gets the account records a new one.

Where the file `engagement.yaml` says how an account is shared, a later run start applies a change of it. While a row holds the account, only a change to `exclusive` is taken.

A username is one account: `engagement.yaml` may hold one password or hash entry for it. The ledger keeps every account it has recorded, so renaming such an entry, or providing a username that a worker already recorded, stops every run start until the file names the account as the ledger does.

*In the code:* `state/leases.py` (`state`, `closed`, `unmet`, `lease_refusal`), `state/fold/leases.py`, `mcp/accountguard.py`, `mcp/tools_ledger.py` (`lease_account`), `coordinator/stages.py` (`account_leases`, `release_leases`), `coordinator/startup.py` (`install_provided_creds`).

*Read next:* [`ledger.md`](ledger.md), [`stages.md`](stages.md), [`sessions.md`](sessions.md).
