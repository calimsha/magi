# The engagement directory

Each engagement lives in one directory on the host, `<engagements root>/<owner directory>/<slug>/`. The directory holds the ledger, the operator's inputs, the run's records and the deliverables. The engagements root is `$MAGI_ENGAGEMENTS_ROOT`, else `./engagements` of the working directory; a host command that takes `--root` uses that instead. The owner directory follows from the target owner: `clients`, `programs`, `labs` or `own`, as the owner's file under `content/owners/` says.

## What counts as an engagement

One rule decides which directory is an engagement, and the web, the CLI's `--eng`, the host agent and the lifecycle commands all apply it. The directory must lie exactly two parts below the root, and neither part may start with `.` or `_`. That holds for its real path too, once every symlink is followed, so a link into the archive or into a deeper folder does not qualify. The directory must hold a ledger, which `magi new` creates together with it, and its `engagement.yaml` must resolve inside it. An archived engagement obeys the same rule with the archive as the root and `<slug>@<stamp>` as its name.

A surface can ask by owner and slug, by an absolute path, or for the list of all engagements, and each answers a refusal in its own way: the web with a 404, the CLI with exit status 2.

`-d DIR` and `$MAGI_ENGAGEMENT_DIR` are outside the rule. A CLI command given one of them, or neither, takes that directory (by default the working directory) as it stands. Most commands then ask only that it hold a ledger, and a few that work without one, such as `pod up` and `engagement validate`, do not ask even that. An archive's path given with `-d` is therefore opened like any other directory, writable by a command that writes.

The web opens an archived engagement for reading alone. The commands that act on an archive are `restore`, `delete-archived` and `findings import`, which reads one as a source.

## Privacy

Only the operator reads an engagement directory: directories are 0700 and files 0600. Every `magi` process runs with umask 077, and each coordinator start tightens a tree made under an older mode. That walk leaves symlinks alone and skips `workspace/`, which belongs to the pod's users; the run's log names up to ten paths it could not change. One command makes an exception: `report render` writes its files 0644, so that the operator can hand them on, and the next coordinator start tightens them like any other file.

*In the code:* `cli/main.py` (`_private_files`), `engagement/loader.py` (`scaffold`, `restrict_tree`), `coordinator/telemetry.py` (`Telemetry`), `fileio.py` (`write_private`, `write_atomic`, `private_dir`), `commands/ops.py` (`CUT_MODE`).

## Redaction

The harness masks secrets in some of what it keeps of a session and leaves the rest raw, the transcripts and the artifacts among it. Which file is masked on which engagement is told in [`../security.md`](../security.md#c3-what-the-harness-writes-and-keeps-is-redacted). Two means do it. One takes out the values of the provided credentials, unless a value is shorter than six characters. The other is the secret detector.

The detector has a rule for prose and a rule for command lines, and a text that may be either passes both. The prose rule masks what looks like a secret by itself: a private key block, a key with a provider's prefix, a JWT, a bearer credential, a password in a URL, a long random run. It also masks the value of a pair whose key holds a word such as password, secret or token. The command rule adds the flags that carry a secret in each command it knows.

A pair is read only when its key is followed by `:` or `=`. Written as `password => x` or as `set_password("x")`, a secret can stay in whole or in part. The value of a bare `token:` or `secret:` in prose stays when it is a word that names a state, such as `expired`.

A session streams its text in fragments. Each text is put together before it is masked, and masked before it is cut, so a secret across the cut leaves no prefix. The text counts as whole when an event of another kind arrives, so a secret with a status or an error in its middle is read in two parts. A text past 64,000 characters is written in pieces, each ending where no secret was found.

*In the code:* `redaction.py` (`redact_secret_text`, `redact_command`, `redact_free_text`, `redact_values`, `record_spans`), `coordinator/telemetry.py` (`Telemetry.write_event`, `Telemetry.write_streamed`, `Sink`).

## What the directory holds

| Path | Written by | Holds |
|---|---|---|
| `engagement.yaml` | the operator; the harness writes it through one locked read-modify-write | kind of work, target owner, mode, typed scope, pod, rules of engagement, setting overrides |
| `.engagement.lock` | every locked edit of `engagement.yaml` | the flock that edit holds |
| `brief.md` | `magi new`, the operator | the brief as written; a run only reads it, and once it was read the planner's session alone reads it whole |
| `.brief-intake.json` | brief intake | the sha256 of the brief once what it leaves to the operator was put to him, the rules still to be put to him, the sha256 of the texts whose bans were read or approved unread, each pair of a scan or a setting and a sentence that was applied, and the sentences that only name something |
| `endpoints/` | the operator | the documents that name a target's endpoints, at its top or under `endpoints/<host>/`; each run start reads them, never following a link |
| `magi.db` | the ledger's store | the ledger, and beside it the run tables; SQLite's write-ahead log and shared-memory files, `magi.db-wal` and `magi.db-shm`, sit next to it while a connection is open |
| `creds/` | `cred add`, `magi new --creds`, brief intake; `cred remove` deletes | provided secrets, `<label>.<type>`; the ledger holds references only, `evidence/provided/<label>.<type>` in the pod |
| `vpn/` | `pod vpn`, `magi new --vpn` | the VPN config, `.ovpn` or `.conf`, and the auth file; without a gateway an `.ovpn` gains the wrapper's DNS hook lines |
| `gateway/in/rules.json` | magi-core (`magi gateway keep`), where `pod.gateway` is set | what the scope admits, for the pod's gateway ([`scope.md`](scope.md#the-gateways-rules)); replaced whole, at every change and every 20 seconds |
| `gateway/out/` | the pod's gateway | its state, its certificate, the names it resolved, its contacts and a line for each web request (`web.log`) |
| `gateway/settled` | `magi pod up` | the start of the pod that was last settled behind its gateway ([`pods.md`](pods.md#behind-a-gateway)) |
| `gateway/out/web/<start>/<n>` | the gateway's recorder, while `pod.gateway_tls` is `all` | the request and the answer of that line, whole ([`operator.md`](operator.md#the-web-history)); 5 GB at most, and a purge of the evidence removes them |
| `gateway/kept/<start>-<n>` | the check of a finding's proof | the exchanges proofs cite, each as it was checked, until a purge of the evidence |
| `artifacts/` | the auto-ingest, `ingest_file` and the harness's fetches | bulk tool output kept whole, `<sha256>.<kind>.zst`, a pipeline's tables among it; no deliverable names one, and a purge of the evidence removes them |
| `findings/` | promotion; created with the engagement | accepted finding drafts, each with the review after the version it judged |
| `evidence/` (code audit) | close-out | the evidence files the promoted internal documents cite, at the path they cite |
| `attachments/` (code audit) | close-out | the evidence files `report.md` cites as `attachments/<path>`, delivered with it |
| `poc-hashes/` | the cve helper's fetch and unpack tools, in the hub process | `<CVE id>.sha256`, in sha256sum format, for every file fetched into the pod's `loot/pocs/<CVE id>/` |
| `transcripts/` | the runtime; created with the engagement | per session, `<worker>-<session id>.jsonl`, the backend's record copied raw when the session ends or pauses, unless the copy fails or the backend kept none; and `<worker>-<session id>.served.json`, written as the session starts, what it was started with: its role, binding, model and thinking level, its tools, its system prompt, its limits, the files of its review, and the ledger positions of the scope and settings its calls were launched under |
| `analysis.md`, `writeup.md` (flag hunt), `dossier.md` (OSINT), `report.md` (code audit, pentest, external surface, red team), `executive-summary.md` (pentest, external surface, red team), `inventory.md` (pentest, external surface, red team, bug bounty; once the inventory holds an asset), `ledger.md` (code audit, pentest, external surface, red team) | close-out | the deliverable set under these names: a written document promoted from the pod, a view as rendered from the ledger |
| `deliverables/` (bug bounty) | close-out | the set's `index.md` and one `<finding id>.md` per candidate finding |
| `renders/` | the `report render` command | the cuts the operator rendered from the ledger, one file per document and selection, `<view>[-<lowest severity>][-<lowest grade>][-by-instance].md`; never a promoted document's place |
| `debrief.md` | close-out, or a run that pauses at a standstill with only held targets left | the debrief |
| `planner-internal.md` | the `picture-render` command | the standing orders and the planner's pictures, rendered whole; internal, private and no deliverable |
| `coordinator.lock` | the coordinator; a planner's turn outside a run; a creation, a stop or a removal of the pod; a command that records a request while no run is live | the lock that keeps a second coordinator out, holding its holder's pid, host and start, and a run's id or what another holder does. The release empties it, so a run's record the next holder finds is that of a killed run, which the next run ends as `interrupted` |
| `coordinator.state.json` | the coordinator | the heartbeat, replaced whole at each beat: status, workers, notices |
| `coordinator.cmd` | the registry, magi-web | nudges to a live run, one JSON line each, which the coordinator clears as it reads the commands the ledger records |
| `coordinator.log` (+ `.1`) | the coordinator | the run's event log, JSON lines, masked as above, which moves to `.1` at 20 MiB |
| `coordinator.out` | a run the web or the registry started | its raw stdout and stderr, each run headed by a time line |
| `planner.out` | the process that answers the operator while no run does | its raw stdout and stderr, each process headed by a time line; the last line of one that could not answer says why |
| `.pod-tooling.md` | the runtime | the pod's tool inventory for a worker's first message, keyed by the container's name, cached for a day and dropped when a tool install lands |
| `state.json`, `map.json` | `magi state export` | a snapshot export of the ledger |
| `threads/` | the coordinator, a planner's turn outside a run and magi-web | `planner.jsonl`, the planner's thread; `index.json`, when it was made and last appended to; `<tid>.live`, the record of a turn while the turn still writes it; `.lock`, held by every write, and `.approvals`, held shared while a card's approval runs |
| `workspace/` | the pod | the optional `pod.workspace` target; the tightening walk leaves it to the pod's users |
| `audit.jsonl` (an archive only) | `archive`, `magi audit sweep` | the engagement's audit lines, moved out of the root's trail |

Beside the directory, in its owner directory, sits `.<slug>.planner.lock`, the lock a turn of the planner's session holds. `archive` and `delete` take it too, so that no turn starts while the directory moves.

The engagements root keeps a few files of its own:

| Path | Holds |
|---|---|
| `.audit.jsonl` | the audit trail: the lines of the live engagements, those that name no engagement, the line of every deletion, and the line of an archive while one of that engagement exists; until a sweep, also the lines of names that are no engagement |
| `.audit.lock` | the trail's lock, held shared by every append and exclusively while lines move |
| `.audit.key` | the root's private key, 32 random bytes as hex, mode 0600, made on first use: a line whose engagement name is stored redacted carries as its key the first 32 hex digits of the HMAC-SHA256 of the name under it |
| `.web-sessions.json` | the web's session and known-device digests, with an HMAC fingerprint of the web token |
| `.conform.out` | the output of the last conform job |
| `_archive/<owner directory>/<slug>@<UTC stamp>` | archived engagements |

*In the code:* `engagement/layout.py` names the ledger, the locks, the brief, the endpoint documents, the coordinator files, the threads, the transcripts, the artifacts, the archive and the close-out documents, with `turn_lock_path` for the turn lock; the other paths are named by their writers: `engagement/artifacts.py` (`copy_in`), `engagement/loader.py` (`edit_engagement`, `save_provided_creds`), `engagement/intake.py`, `engagement/threads.py`, `engagement/pochashes.py` (`HASH_DIR`, `record_hashes`, called by the `poc_fetch` and `poc_unpack` tools), `coordinator/telemetry.py` (`Telemetry`), `coordinator/commands.py` (`append_command`, `take_commands`), `coordinator/lock.py`, `commands/runs.py` (`RunManager.start`, `TURNS_FILE`), `commands/ops.py` (`save_vpn`, `_report_render`, `_picture_render`, `_cred_remove`), `runtime/plumbing.py` (`keep_transcript`, `keep_served`), `exec/inventory.py` (`tooling`, `forget`), `cli/state_cmd.py` (`export`), `commands/audit.py` (`AUDIT_FILE`, `LOCK_FILE`, `KEY_FILE`, `ENGAGEMENT_TRAIL`), `web/sessions.py` (`SESSION_FILE`), `runtime/maintenance.py` (`CONFORM_LOG`).

## Archiving and deleting

Four lifecycle commands move or remove an engagement directory: `archive`, `restore`, `delete` and `delete-archived`. `archive` and `delete` refuse while a run is live and while a turn of the planner's session runs.

Before the directory moves or goes, a command reads from its ledger which sessions the engagement owns on the runners, and prunes them afterwards. The pruning is best effort, and the command's answer says when some were left. A ledger written by a newer MAGI, or one below the floor ([`ledger.md`](ledger.md#versions-and-floors)), is not read: `archive`, `delete` and `delete-archived` refuse the engagement, and for one below the floor they say what the operator does by hand and what stays behind. A damaged ledger counts as owning no session, and the command goes on.

`archive` moves the directory to `<root>/_archive/<owner directory>/<slug>@<UTC stamp>`. With `--purge-evidence` it first removes the pod with its private workspace, then drops `evidence/`, `attachments/`, `artifacts/`, `transcripts/`, `threads/`, `gateway/` and the run logs. The purge is of evidence and not of secrets: the ledger, the findings, the deliverables, `renders/`, `workspace/`, `creds/`, `vpn/` and the brief all stay in the archive.

`delete` removes the pod with its workspace and then the directory. When the pod cannot be removed, nothing is deleted; the operator can also ask for the pod to be left. `delete-archived` does the same for an archive and leaves the pod when a live engagement uses one of the same name. Neither touches a `pod.workspace` directory. `restore` moves an archive back and refuses when an engagement of that name exists.

An engagement's audit lines follow its directory. `archive` moves them from the root's `.audit.jsonl` into the archive's `audit.jsonl`, `restore` moves them back, and `delete` removes them. `delete-archived` removes the archive's own file; lines the root's trail still holds for that engagement go to another archive of it, when there is one. The line of a successful deletion stays in the root's trail for good, and the line of a successful archive while an archive of that engagement exists.

A line names its engagement as written. When the secret detector changes the name, the line stores the redacted name and an HMAC of the real one under the root's key, and the moves compare that HMAC. Every append holds `.audit.lock` shared, and a move holds it exclusively while it rewrites the trail. An append that cannot take the lock within thirty seconds, or cannot write, is logged and lost.

`magi audit sweep`, also on the Audit log page, files what the root's trail still holds for engagements that are not live. An archived engagement's lines go to its newest archive, or to the one a line names in full. The lines of an engagement that exists neither live nor archived are dropped, except for the lines of deletions and those known only by an HMAC that matches no archive.

*In the code:* `commands/lifecycle.py` (`_live_engagement`, `archive`, `restore`, `delete` and its `remove_pod`, `delete_archived`, `purge_pod`, `EVIDENCE_DIRS`, `EVIDENCE_FILES`), `engagement/artifacts.py` (`purged`), `commands/audit.py` (`Trail`, `rewriting`, `sweep`, `_kept`, `audit_key`, `engagement_key`), `layout.coordinator_live`, `layout.turn_lock`, `runtime/prune/`, `pods/manager.py` (`PodManager.purge`).

*Read next:* [`ledger.md`](ledger.md), [`pods.md`](pods.md), [`engagement-files.md`](../engagement-files.md).
