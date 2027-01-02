# Worker tools

A worker session acts through the tools the harness serves it and through nothing else. With them it runs commands in the pod, writes records to the ledger, asks for decisions and hands its work back. This document tells what holds across the tools: how a call runs, what is checked before it reaches a target, how a record reaches the ledger, and what the hand-back does.

![How a model reaches a target: a call as text, checked and run by magi-core, and the result back as text or a picture](../images/model-to-target.svg)

What one tool takes, returns and refuses is told in its own description and schema, which the model reads with every call. Which role is served which tool is in [`roles.md`](roles.md#what-each-role-is-served).

## The registry

`mcp/registry.py` declares each tool once. A declaration says which roles are served the tool, and on which kinds of row; a few tools have a further condition (`served`). A tool that acts on a live target, such as a terminal session or a pipeline, is not served on a repository or its audit surfaces. The declaration also fixes five things about a call:

- whether it counts against the session's budget and whether it is watched for standstill ([Budgets](#budgets));
- whether it is work, which is counted for the session and, for a handler, on its row;
- whether its calls run one at a time, in the order they arrive ([A call](#a-call));
- how a long result is shortened;
- how the result can be read again once it was taken out of the session's context ([`sessions.md`](sessions.md#the-context-line)). A tool that declares no way is never taken out, because its call acted or read something that changes.

A session's set of tools is computed from the declarations by `served` and kept nowhere else. A tool without a body, or a body without a declaration, stops the process when the tools are loaded.

To add a tool, declare it and write its body as a method of a `Bodies` class. The method's name, parameters and docstring become the tool's name, schema and description. The record tools and the hand-back are made from tables of their own.

### Where a rule stands

A rule that a worker reads has one home. What a tool takes, returns and refuses stands in its description and its fields. What binds every worker stands in `content/rules/core.md`, and how a role works in `content/roles/<role>.md`. A rule that sessions without the tool also need stands in `core.md`, and the description names the section. What a session cannot know beforehand is said by the refusal or the reply.

*In the code:* `mcp/registry.py` (`TOOLS`, `Tool`, `served`, `check_bodies`), `mcp/worker.py` (`build_worker_mcp`), `state/tracks.py` (`row_kind`), `runtime/prompt.py` (`text_for`).

## Isolation

The agent program, pi, starts without its own tools. It loads only the extensions the harness names, and its list of tools is narrowed to those of MAGI. As a second line, MAGI's extension refuses any tool whose name does not begin with `mcp__magi__`. The model test, `conform`, checks for each binding that pi's own tools are denied.

Each session has a tool server of its own, on an address that holds a random token. Whoever has the address is the session, so it is given to nobody else.

*In the code:* `docker/runner-pi/magi.ts`, `runtime/pi.py`, `runtime/conform.py` (`builtins_denied`), `mcp/hub.py` (`WorkerHub`).

## A call

Every call goes through one wrapper, in this order:

1. The steers waiting for the session are taken, to be put before the result.
2. A call that arrives after the session has ended is refused.
3. The settings and the scope in force are read from the ledger.
4. The call is counted, and refused when the budget is spent, unless its tool is budget-free.
5. The tool's body runs, with the checks of the sections below.
6. A long result is shortened. What the operator wrote to the planner while its call ran is put before the result, and the harness's notes are added ([The reply](#the-reply)).

The body runs in a thread, which cannot be killed. When the call is cancelled or the session ends, a stop signal is set. The body looks for it before each access to the pod and each write to the ledger, and goes no further. A steer can cancel a call this way without the connection being closed.

pi may send several calls at once. The `session_*` and `gui_*` tools, and a `wait_for` on a terminal session, depend on their order, so their calls run one at a time per terminal session or screen, as they arrived. A command that types on the screen through `xdotool` does not take its turn there.

The harness keeps a short journal of a session's calls. When the work moves to another binding because this one failed the session, for example by a refusal of the model or a rate limit, the next fresh session is given the end of that journal, so that it can go on.

*In the code:* `mcp/worker.py` (`_wrap`, `_Call`, `InForce`, `_ClientGiveUps`), `callstop.py`, `mcp/panes.py` (`in_order`), `runtime/ending.py` (`stopped_work`).

## Refusals

A refused call answers `REFUSED:` and the reason, and a failed one `ERROR:` and the reason. Both are ordinary results, so the model always reads why. A refusal says what to do instead where there is something to do. A tool refuses by raising `ToolRefused`. The ledger's own refusals, those of the exec service and arguments that do not fit the schema read the same way.

Refusals in a row count. After 6 of them the turn ends and the session gets one last turn to hand back. A refusal that only asks for a hand-back in another form, for example a shorter text, does not count, and it ends the row as a success does. The tool raises it as `FormatRefused`.

*In the code:* `mcp/refusal.py`, `mcp/worker.py` (`REFUSALS`, `TurnGuard`, `_failure_line`), `runtime/turnloop.py`.

## Checks before a call runs

A text that a call would run is read once, and every check decides from that reading. How it is read, and what counts as contact with a destination, is told in [`scope.md`](scope.md#the-argument-check). A command is checked in this order:

1. The rules of engagement: outside the testing window, or during a blackout, no command runs, also none that contacts nothing. Reading files, jobs, terminals and the screen goes on; `gate_census`, which reads the repository, does not.
2. The recon guard, while the run may only look (`roe.depth` is `recon`).
3. The account guard and the credential guard, when the command uses a recorded credential.
4. The login guard, when the command logs in where a limit on logins holds or while an account is reserved.
5. The scope check.
6. The brute-force guard.
7. The noise guard.
8. The engagement's rate limit, where one is set. A command that contacts a destination takes one token.

The first check that refuses ends the command; the other commands of an `exec_batch` still run. What a passing check has to record, such as the use of a credential, is written only when all of them have passed. Four further checks look at the same text for what they guard: bulk deletes, what a command does at a target, code from the PoC quarantine, and signals to a pipeline's job. One table holds, for each kind of text (an `exec` line, a typed line, a script, a program, a list and so on), the checks it passes in their order, and for each check it does not pass the reason.

The checks follow a text wherever it goes in. A line typed into a terminal session is checked before Enter is sent, and so is a line typed on the screen. A script or target list that a command names is read from the pod and checked with it; which files are not read is told in [`scope.md`](scope.md#files). A script is also checked when it is written, but no credential counts as used then, and no bulk delete or other act at a target is held. A script or target list that a line typed on the screen names is read and judged like one of a session, a relative path from `/workspace`. Where the pod lacks the file and the line does not write it itself, the line passes with a note that it was not read (KL-17 of [`../security.md`](../security.md)).

These guards stop a model that skips a rule by mistake. They do not stop one that hides a step inside a program, builds a name from pieces or encodes a command. The security properties and their limits are stated in [`../security.md`](../security.md).

The recon, account, credential, login, brute-force, noise, delete and act guards are each a module with three functions. `read` takes what it decides by from the ledger and the pod, `decided` rules on that alone, and `record` writes what follows. `WorkerContext` runs them, and no guard decides for another. A guard whose act is of a kind the engagement refuses whole refuses it first, before it looks for an approval or asks for a gate ([`gates.md`](gates.md#refused-steps)).

*In the code:* `mcp/guard.py`, `mcp/calltext.py`, `mcp/linecheck.py` (`EXEC` and the other kinds, `passes`), `mcp/worker.py` (`rule`, `refused`, `recorded`, `check_scope`, `check_roe`), `mcp/panes.py`.

## The gate's answer

A handler's call that opens a gate, or finds it already open, waits for the decision, at most 10 seconds from the gate's opening. The gate policy often decides in that time. The call then returns one of three answers:

- `approved:`, and the handler takes the step now. A command that the noise, credential or login guard had refused is checked again and, if it now passes, runs in the same call.
- `denied:`, with the reason. A gate that is no longer needed answers with that instead.
- `parked:`, when a person has to decide or no answer came in time. The handler goes on with other work. How the decision reaches it later is told in [`gates.md`](gates.md#telling-the-session).

So wait `gate_request`, `tool_request`, `record_fixture` and `record_cleanup` where they need a decision, and the credential, login and noise guards. The delete guard, the act guard, and the scope check where the policy for unknown hosts is `gate`, open their gate and refuse at once. For a change, or the deletion of one object, the act guard opens none and names the request to make.

A scout opens a gate only for a pipeline or, on a host the operator picked, for a request or a published check. It does not wait. A request or a check is answered as parked, and `pipeline_start` is refused with the word to hand the step back. Any other session opens none. Where it would need one it is refused and told to say so in its hand-back.

*In the code:* `mcp/worker.py` (`WorkerContext.awaited`, `reply`), `mcp/tools_ledger.py` (`LedgerTools.gate_request`), `state/gate_ask.py` (`answered`, `parked`).

## The noise guard

A burst of requests can lock accounts, raise alarms or bring a service down. The guard estimates how many requests a text sends. It refuses a request that is repeated 100 times or more against one host with no pause between them, and one that may try another password each time from 10 on, since a few wrong ones lock an account also where no limit on logins is known. The field's name tells a password, an option for one, or its place in a login such as `user:$p`; a one-time code is none. A login that a tool's own argument gives and that is the same each round (`-u bob:pw`) is no try, and its requests count as plain ones. It may change where it holds a variable that a loop or a function of the line sets, an argument of a function or a script, a substitution, or the item of a runner such as `xargs`. Loops in one another multiply, those that call a function which loops included, but not a shell's loop around a program that loops itself. Loops after one another on one host add up, unless a pause stands between them. A loop over a list that the text writes out has as many rounds as the list has items, be it in the loop's own head or in the one value the text gives the shell variable, the array or the program's name that stands there. A loop whose count cannot be read, such as `while true` or `seq 1 $N` where nothing on the line says what `$N` is, counts as unbounded, and so does a product or a sum with one. A pause of one second in the loop makes it pass, except where the requests run in parallel; on a shell's line that is a `sleep` the loop runs, never the word in what it sends. The host is the one that the repeated commands contact, or, in a program's source, the one the whole source contacts. Where that is several, the loop passes; a host that a request only names, in a header, a parameter or as the realm of a login, is none of them. Tools whose purpose is repetition, such as hydra, are always a burst.

Scanners such as nmap, nuclei or ffuf are not held here. How much they send is in a word list or a range that the command does not show. The scope check holds them, and the rate limit where `roe.rate_limit_rps` sets one. A loop around one is a repeated request like any other, and one whose options make it a flood is the [act guard's](#the-act-guard).

For a session that may open gates, the refusal opens a `noise` gate that names the **form** of the burst: the path that is asked repeatedly, `tool:<name>` for a guessing tool or a full collection, or `*` for a loop with no fixed path and for loops on different paths that are a burst only together. An approval holds for that form on the host of the row that asked, until the operator denies it. It covers nothing else, not even a path below the approved one. A denied form is refused without a new gate.

A full collection of an Active Directory domain is held in the same way, because it asks every computer of the domain. The refusal names the quieter collection that needs no gate.

*In the code:* `mcp/noiseguard.py`, `mcp/rounds.py`, `state/gate_ask.py` (`burst_form`, `stands`).

## The recon guard

While `roe.depth` is `recon`, a worker's own commands may only look at a target. A scout asks a host through a [request](#requests), a lookup or a [published check](#published-checks), which the harness reads as data and sends itself. In the shell it may run anything that contacts no target, for example a program that filters stored results.

A few tools can be typed at a target even so (by the scout of a host the operator picked, at that host alone), such as `nmap` or `openssl s_client`, because a port that speaks no HTTP cannot be asked by a request. The tool's row in `exec/extract/specs/` lists the options that only look. Any other option, and a value the command does not show, is refused.

A program's source is read when it is written and when it is run. It is refused when it opens a connection or starts another program. A program that comes down a pipe is refused. Other source that is not read, such as a module or compiled code, is judged by what the command gives the program.

The refusal opens no gate. Only the operator changes the depth.

*In the code:* `mcp/reconguard.py`, `exec/extract/specs/`, `mcp/worker.py` (`WorkerContext.recon`).

## The brute-force guard

Guessing passwords is a last resort, so the guard first asks whether what the target already shows was read. It looks at two things.

**Guessing online**, with a tool such as hydra or kerbrute and a list of passwords, is refused while the host's row has not settled two foothold checks: `credential-stores` and `services`. The refusal names the map fact that settles each. After that the noise guard still applies. Trying one known password for many users is no guessing and passes, except with a tool whose every run counts as guessing (`kerbrute passwordspray`).

**Cracking a hash offline**, with hashcat or john, always needs the operator's decision, in every mode. He can give it in advance: `roe.crack_lists` holds the word lists his brief names, or that he set himself, and a crack whose guesses all come from one of them runs without a gate, under any rule files and for as long as it takes ([ADR-0072](../adr/0072-a-word-list-the-brief-names-is-the-approval-of-a-crack.md)). A list is known by its file name, with or without extension and compression, in whatever directory the pod keeps it. The pod's own copy is meant, so a file that a worker wrote with `write_file` does not count under that name; one that a worker's command made is not told from the pod's.

The list decides only on hashes the harness can read: those of a file the pod holds, or one that the line spells out. A crack of anything else is refused until its input is a file, named in full. Where the operator denied an input on the row and that input can no longer be read, the list decides nothing there, since any other file may hold the same hash, and each crack asks him.

For any other guess, such as another list, a mask, a combination, a part of a list or words on standard input, the handler asks with `gate_request(kind="crack")` and says what it tried first. An approval covers exactly that hash or file on that row. A command that names no hash or file is refused, since no approval could cover it.

One crack is refused though nobody denied it, unless the operator approved that exact input: a word list for an account whose password a system made, where the hash itself says whose it is. One guess is left for such an account and needs no question, the default password it is set up with. `content/hash-accounts.yaml` says which forms of a hash name an account, which of those accounts are a system's and what their default is. A form that names no account, such as the answer to a time request, is not caught.

The operator's denial of a hash wins over a list his brief names, in whatever file the hash is given again. Where the hash names an account and its realm, the denial holds for every other hash of that account too.

*In the code:* `mcp/bruteguard.py`, `mcp/cracks.py`, `exec/extract/specs/__init__.py` (`Attack`), `state/gates.py` (`CRACK`).

## The delete guard

A command that deletes objects without naming each one is for the operator to decide, in every mode. That is a delete by a pattern, by date, from a list the command does not show, or of a table's rows without a condition or with one that compares openly (`id > 0`, `BETWEEN`, `IS NOT`) and names no row by `=` or `IN`. A file or directory removed by its name is none.

An HTTP client that deletes (`curl -X DELETE`, `wget --method=DELETE`, `http DELETE`) is read as `rm` is: one URL is one object, whatever `?` or `*` it holds, and a loop over items the command does not show is a bulk delete. In what a runner such as `xargs` or `find -exec` repeats for each item, a delete is bulk where an item may fill what it deletes: the runner adds the items at the end or gives them another name than `{}`, an item names the machine, or an operand holds the item, a variable or a pattern or is a relative path. An operand spelled out in full is one object, however often it is deleted. A copy that deletes what its destination holds beside the source (`rsync --delete`, `aws s3 sync --delete`, `gsutil rsync -d`, `az storage blob sync` unless it is told not to) and the delete of a store or of a tree in one (`aws s3 rm --recursive`, `gcloud storage rm -r`, `az storage container delete`) are bulk by themselves, and a dry run is none. A whole Azure resource group or Google project (`az group delete`, `gcloud projects delete`) counts as one object. In a program the guard sees requests that delete in a loop over a directory, or over what a request brings where the loop's own line makes that request. A list the command writes out counts as named, a range (`{1..50}`, curl's own `[1-50]`) included.

Where the delete acts decides whether it is held. On another machine it always is, and a URL, the `host:path` of a copy and an `s3://` or `gs://` address lie on one. In the pod it passes only under `/workspace` or `/tmp`, and only when the guard could read from the text that it acts there. A path written from `/workspace/` or `/tmp/` on is taken to stay there whatever a variable or a loop puts behind (`/workspace/out/$x`), so a part filled in with `../` reaches other files of the pod. When the guard cannot tell the machine or how the path begins, or a `..` is spelled after such a part, it holds the command.

The refusal opens a `destructive` gate that shows each statement, its place and the commands around it; any session but a handler's opens none and is told to hand back. An approval lets that command run once, at that place. A denial bars its statements on the row, wherever they would run. The handler does not wait for the answer: it goes on with other work and runs the command again when it is approved.

*In the code:* `mcp/deleteguard.py`, `mcp/once.py`, `state/gate_table.py` (`ONCE`), `state/gates.py` (`History.single_use`, `History.barred`).

## The act guard

On a client's and a program's target three kinds of act are for the operator to decide, in every mode: a command that destroys a store or a tree whole (`rm -rf /srv/app` over ssh, `DROP TABLE`, `mkfs`), one that stops or restarts a machine or a service (`shutdown`, `systemctl restart`), and one run for the load it makes (`hping3 --flood`, `ab`, `ffuf -t 200`). The tool's row says which it is, and the walk of the line says where it acts ([`scope.md`](scope.md#what-a-command-does-at-a-target)). What stops or floods in the pod is the worker's own affair. What destroys there is so too, except at a path that the text tells to lie outside `/workspace` and `/tmp`, by the delete guard's rule for a path, since a share of the client's may be mounted there. A path that a variable hides (`d=$(mktemp -d); rm -rf "$d"`) is told by nothing and passes.

What acts where the text names no machine counts as at the target, and so does every line typed into a session. The terminal may be held by another program than the pod's own shell, one that no tool's row names among them, so a worker does through `exec` what it means for the pod.

The refusal opens a `destructive`, a `state-change` or a `noise` gate that shows the command, the machine it runs on, what carries it there and the line it stands in. A long line is cut and a here-document left out, each with a digest of the whole. For a line typed into a session the machine is the one that the line which opened the pane reaches, until another program takes the pane over; from then on the gate says that no machine is named. No password stands in it, nor in the delete guard's gate: besides those that the words around them give away, every value that a tool's row marks as a credential is masked, in its own word or in what a variable holds.

No approval of another step covers it: neither one of a change the worker asked for, nor a fixture, nor `roe.auto_approve`. An approval serves one run, so two like lines typed in one call need one each. For the rest its gate lives as the delete guard's does. When that guard holds the text too, its gate names every other step in it that destroys or deletes, so that one run meets one `destructive` question.

**A change, or the deletion of one object**, that a row tells at such a target needs an approval. Such are a `PUT`, an upload, `useradd` over ssh, an `UPDATE` that a database client sends, `kubectl patch`, and a file copied or redirected to the target. The approval is one that the session's row asked in its stage in course: of a `state-change` gate, of a change on a fixture that is still owed, or of a `destructive` gate that names no clean-up item to remove. A deletion needs the last, which covers a change as well, since the reset of a password is asked as one. The guard reads the kind of the gate and its stage and never its wording. One approval therefore serves every change that the row's commands show until the stage ends, and a worker that asked first is not asked again. The next stage asks for itself ([`gates.md`](gates.md#how-long-a-decision-stands)).

An approved [build](#the-poc-guards) covers in every stage what its own files do, as far as the kind of its gate goes: a change, and behind a `destructive` gate the deletion of one object too. The guard knows a file for one by where the pod resolves it, and only where the line runs it. A change that stands beside the build on the line, or that hands one of its files to the target, needs an approval of its stage, asked without the build.

Two cases need no approval. The undoing of an item of the row passes in any stage, where the item's `removal` or note spells what the command names. That holds for a fixture still owed, for a state to be set back, and for an artifact whose removal the operator approved. And a kind that the gate policy approves by itself, as `ctf` does, passes with no gate.

Any other change is refused, and the refusal names what covers it and the request that asks. Where the policy denies the kind it says that too. The guard opens no gate, because only the worker can say what the change is. A session of another role is told to hand the step back, even where the row has an approval.

A change or a deletion of one object that is typed into a session is judged more finely, since a worker writes files in the pod from its sessions too. The line is the pod's where it is the first of its call and the shell that the pane was opened with waits for it at its prompt. The guard asks the pod for that as it checks the line. The shell then has the terminal and edits the line itself, which is not so while a program it started runs, nor in a loop of its own that reads what is typed. Typed into anything else the line counts as at the target.

A loopback address counts as at the target, since a tunnel may lead from there to one. A code audit and OSINT have no live target but local instances, on a loopback address or on `10.77.0.0/16`. There whatever a command does without reaching another machine is the run's own, so a session fills, loads and drops what it started without asking, also where the engagement rules out that kind of step, and only a bulk delete waits. What it does over ssh or by a client's own configuration, as `kubectl` works, is still held.

**An act on an account that the client reserves** is refused at every owner's target, in every mode and whatever was approved, and no gate opens: a new password, a group, a lock, a deletion. The tool's row marks the word of a command that names the account it acts on, and the account is known by the names the [login guard](#the-login-guard) goes by. The row also says where the tool acts on a host's own accounts alone, as `usermod` and a database's `DROP ROLE` do.

The owner's file says which acts wait, the three kinds above, a change and a deletion. A lab's and the operator's own name none of them. There the guard refuses only an act on a reserved account and what the engagement rules out ([`gates.md`](gates.md#refused-steps)).

*In the code:* `mcp/actguard.py`, `mcp/deleteguard.py` (`razed`), `mcp/pocguard.py` (`build_run`), `mcp/once.py` (`placed`, `masked`), `mcp/worker.py` (`WorkerContext.checking`, `WorkerContext.held_uses`, `WorkerContext.on_change`, `WorkerContext.remote_targets`), `mcp/calltext.py` (`Shell.own`), `exec/service.py` (`ExecService.session_shell`), `exec/extract/acts.py` (`Act`), `exec/extract/roles.py` (`credentials`, `subjects`), `state/access.py` (`reserved`), `state/fixtures.py` (`approved`, `removes`), `state/gates.py` (`History.approvals`), `engagement/profile.py` (`OwnerProfile.asks`), `content/owners/`.

## The pipeline-run kill guard

The job of a pipeline's run belongs to the harness, which needs its end to record the result. No worker may end it. `job_kill` refuses such a job. A `kill`, `pkill` or `killall` is refused when it could hit one of its processes, and also, while such a job runs, when the command does not show what it would hit or the pod's process list cannot be read. A worker's own processes are its own to end.

*In the code:* `mcp/killguard.py`, `exec/extract/signals.py`.

## The PoC guards

A cve helper downloads public exploit code, which nobody has vetted. It lands in a quarantine, `loot/pocs/<CVE-id>/`. The helper has no shell. `advisory_fetch`, `exploit_search`, `poc_fetch` and `poc_unpack` each run a fixed script in the pod, the file tools do the rest, and it can write only inside that directory. One fetch leaves the pod out: with the operator's NVD key set, magi-core itself asks `services.nvd.nist.gov` for `advisory_fetch`, after the same checks, and the key reaches neither the pod nor the helper. The harness keeps the digest of each file it downloaded or unpacked outside the pod, in the engagement's `poc-hashes/`.

For the other roles three rules hold:

- Nobody runs a file from the quarantine. Reading one is allowed.
- A file may be copied out only while its content still has the digest that was recorded.
- What is built from such code goes under `builds/<CVE-id>/`. Only a handler runs it, and only once a `state-change` or `destructive` gate on its host that names this CVE as its `build` is approved.

*In the code:* `mcp/pocguard.py`, `mcp/tools_cve.py`, `exec/fetchers.py` (`nvd`), `engagement/pochashes.py`.

## The account guard

A **test account** is a password or hash that the operator provided, or that a worker created and that was approved. A **session** of it is a credential recorded as derived from it, such as a cookie or a token. Several rows may need the same account, and a second login can break the first. How the account is shared says which row may use its password and which a session of it; the ways of sharing, the leases and how an account becomes exclusive are told in [`tracks.md`](tracks.md#test-accounts).

A command uses an account when it is given it, by its reference, its file or its username, and reaches a destination. It is given it also through a pipe, a here-document or a variable set before. Reading the file uses nothing. A helper works on its handler's row and so shares its accounts.

*In the code:* `mcp/accountguard.py`, `state/leases.py`, `state/fold/leases.py`, `mcp/tools_ledger.py` (`LedgerTools.lease_account`).

## The credential guard

A credential is recorded once, by reference and never by value. Before anyone uses it, its use is decided. An approval, or a denial by the operator, holds for all rows and all hosts in scope. A denial by the gate policy leaves the credential undecided, so the next use asks again. A session derived from an approved credential needs no decision of its own. The guard looks at each command that names a recorded credential and reaches a destination, and at the credentials a GUI tool or a pipeline is given:

| The credential | Its use |
|---|---|
| approved | passes and is recorded |
| undecided | is refused until it is decided: a handler's use opens one `cred-use` gate for the credential, whichever row asked first, and waits for the answer; another session is told to say so in its hand-back; where the gate policy approves `cred-use` by itself, as in `ctf`, it passes at once |
| denied by the operator, a test account whose `account` gate was denied, or derived from either | is refused, and no gate opens |
| a provided account that the login check did not log in | is refused in every mode until a later check logs it in or no longer has to check it |
| a provided login whose entry names `targets`, or what derives from one, given to a host none of them covers | is refused on every row and in every mode, and no gate opens; the session takes another login, or says in its hand-back that this one is worth trying there, and the operator adds the target |
| a test account a worker created, not decided yet | is refused until its fixture's approval or its `account` gate decides it |

The targets are read from `engagement.yaml` at each use, never from what the workers recorded of where a login is valid. A host is covered by any name or address the ledger holds for it, a range when all of it is. A command gives a login when it names its reference or its file, or holds its secret as typed together with its user name; a login with no user name is known by the secret alone. The user name by itself is a use on the record and refuses nothing, since a default login may go by the same name. What derives from a login is known by its own reference. A destination the command does not spell passes, as do the pod's own address and a host of `scope.login_only`.

How rows share a test account is the account guard's to decide, before this one.

The record of a use says that a command was allowed to try the credential on a destination. It does not say that the login worked: that is the outcome its session owes ([`stages.md`](stages.md#owed-records)). One is written per credential, destination and session, none for a reviewer.

The guard reads one value: the secret of a provided login with targets, on the harness's side, to compare it with a command that names the login's user, or with any where it has none, and reaches a host outside the targets. It enters no text, log or event. Any other password a command types without naming the reference or the user passes and leaves no record.

*In the code:* `mcp/credguard.py` (`read`, `decided`), `exec/scope.py` (`login_scope`), `mcp/accountguard.py` (`used`), `state/gate_ask.py` (`cred_gates`), `coordinator/gate_kinds.py` (`_decide_cred_use`), `state/models.py` (`CredUse`).

## The login guard

Refused logins can lock a person out of an account, and a client may say how often one may be tried. This guard counts the logins of each account before they are sent, over every worker, tool, terminal and scan of the run, and lets none past the limit that holds.

**The limit** is the one that the brief or the operator set in `roe.logins`, on every owner's target, and one try short of the lockout policy the run recorded of the realm, on a client's and a program's. Where both hold, an account gets the fewer tries over the longer window. Where neither does, nothing is counted, asked or refused.

**A login** belongs to an account of a realm: a domain, or the host whose own accounts are meant, as those of a web form are. So one account's tries over two services or two hosts of its domain add up. The guard reads the accounts, how many passwords each is given and how often the command's loops send them, from the words of a command, the source of a program and the body of a form. A list file is read from the pod before the command runs, so one that the command writes itself tells nothing. Each password of a list counts, a repeated one too, while a spray counts one login for each account. A login that names no realm, or one that the ledger does not know, counts for the host's own account and for that of each domain the host is in. One with a recorded credential that has opened the account in that realm is no try, until it is refused there.

A command that passes every check leaves its logins in the ledger and then runs. The write itself counts once more and refuses what would pass the limit, so of two sessions that take an account's last try at once, one sends it. What was counted stays, also where the command then fails. A refused login that is read later is the outcome of one counted before, and counts by itself only where there is none ([`ledger.md`](ledger.md#credentials-and-accounts)).

**Past the limit**, a handler's refusal opens one `noise` gate that names the accounts, their realm and the end of the window, and waits for the answer. Any other session is told to hand back. The same happens to a login whose account or number the text does not tell. An approval lets every login of these accounts pass until that end, a denial bars them as long, and the refusal says how a list goes on without them.

**A reserved account**, one of `roe.reserved_accounts`, is logged in to by no command: by none of the names its realm has, in every mode and whatever was approved. Where the ledger does not know the realm, it may be a directory's under another name, so the account's name is enough for a login whose realm is a directory's or is not known. A login as an account that the host keeps itself, on a web form, in a database or of the machine, passes where the ledger knows that host. No gate opens. A list that holds one is refused with the filter that takes its lines out, and a list or a program whose accounts nothing tells is refused while any account is reserved. A form that gives a password and names no account passes. A refusal names twenty accounts at most and no password of a list. That no command changes one is for the [act guard](#the-act-guard).

The harness's own logins pass the same count before they are sent: the login check of the provided accounts, the guest login of the file services' scan, and the check for default logins ([Pipelines](#pipelines)). It asks nobody. What a limit or a reservation forbids is left out, and the journal or the run's record says so.

What the count does not see is stated beside C7 in [`../security.md`](../security.md).

*In the code:* `mcp/loginguard.py` (`read`, `decided`, `record`, `reserve`, `places`), `mcp/logins.py` (`read`), `state/access.py` (`realms`, `counted`, `proven`, `reserved`, `unplaced`), `state/fold/leases.py` (`_try_admit`), `state/gate_ask.py` (`lockout_pending`), `content/owners/` (`lockout_stop`), ADR-0075.

## Fixtures and removals

A **fixture** is an object that a handler is about to create on its target, such as an account or an uploaded file. The handler registers it with `record_fixture` before it exists, and says how it is removed. From then on the row owes its removal. Registering first is what lets the ledger show that the run made the object.

**A change on a fixture**, its creation included, is asked with `gate_request(kind="state-change", fixture=<id>)`. That makes a `state-change-own` gate, which the operator can approve in advance for the whole run with `roe.fixtures`. The fixture has to be on the handler's own row and still owed. A burst, a build, an endpoint or an object named in the same request gets a gate of its own ([`gates.md`](gates.md#kinds-and-who-raises-them)).

**An object that cannot be removed**, such as an order, is registered with `removable: false` and its type, where the target's owner leaves such objects to the operator. The operator decides each type once per host ([`gates.md`](gates.md#objects-that-stay)).

**A name** that the handler gives a host, by a DNS record for example, is registered with the `name` and the `address` it points at. Where that address is the pod's own, a command may use the name for the pod ([`scope.md`](scope.md#decision-order)). Its text says nothing to the scope check: only the two fields do, and the address is compared with those the pod bears at each call.

**An account** the handler creates is a fixture and also a credential. The first `record_cred` of it says `test_account: true` and names the fixture, and the decision on the fixture's changes then holds for the account.

**An object made with what a finding proves**, for example a user created through an injection, names that finding as its `capability`. Using the finding this way is decided once, for every row. The first registration that names an accepted finding opens its `capability` gate and waits. The decision stands in the gate history, where the next registration finds it. A finding the review has not accepted cannot be named.

**A state that others use**, such as a service, a setting or a shared account, is registered before it is changed as well. The run did not make it, so it is no fixture: the handler records it with `record_cleanup` as a `state-change` item, with the step that sets it back, and the change itself keeps its `state-change` gate, which `roe.fixtures` does not decide.

A registered change concerns every row of the target it stands on. That is the target of the handler's own row, unless the record names another one in `host`. A name that no row of the engagement answers to is refused, since nobody would be told: a change on a host that is no target says so in `where`. The ledger keeps the target by its row's own name. Until the change is undone, the brief of each other row of that target lists it, waived items included, and a session at work there is told of it once ([`tracks.md`](tracks.md#shared-intel)).

**A removal** needs no gate for a fixture, nor for a loose end that is no object, such as a changed setting that is set back. Any other object on the target may not be the run's own, so recording its removal opens a `destructive` gate for the item, and the call waits. Denied, the item stays owed. A command that removes something is compared with the row's items by the [act guard](#the-act-guard), as far as the command shows it. The ledger holds the record of the removal, by the same rule for every worker ([`ledger.md`](ledger.md#cleanup-items-and-fixtures)).

*In the code:* `mcp/tools_ledger.py` (`_fixture_tool`, `_fixture_request`, `_hold_capability`, `_hold_removal`), `state/fixtures.py` (`names`), `state/capability.py`, `state/intel.py` (`changes`).

## A listener's port

A handler books a port with `listener_request` before it listens on one. Behind a gateway (`pod.gateway`) a callback reaches the pod only once the gateway has taken the booking, so the tool waits until the gateway's state names the position of the booking in the ledger, ten seconds at most. The answer then ends with the callback address, the tunnel's while the VPN is up and the gateway's outer one otherwise, since the pod itself holds neither. A gateway that did not follow in time makes the call a refusal. The row keeps the port and may ask for it again, because only the coordinator gives a port back.

A port that a protocol fixes is booked by its number. When another row holds it, the refusal tells the handler to hand back `waiting_for: port`, and the row's next stage starts with the port booked ([`stages.md`](stages.md#a-hand-back-that-waits-for-a-test-account-a-session-a-port-or-a-decision)). When a booking ends is told in [`sessions.md`](sessions.md#pod-work).

*In the code:* `mcp/tools_ledger.py` (`LedgerTools.listener_request`), `state/listeners.py`, `exec/gateway.py` (`wait_applied`, `callback`).

## Budgets

A worker session has a number of calls, its role's `max_tool_calls`; with none set it has no limit. Past it, each counted call is refused, and the session gets a last turn with 3 calls to record and hand back. The operator can raise a running session's limit with `/budget`. A turn of the planner has its own number: `roles.planner.max_tool_calls`, 24 by default, or 12 for a turn that an operator's message opened. The first message that another turn reads on its way leaves it 12 at least. Its `queue` and `stage` are not counted, so that a queue refused for stages the planner has to answer first can be sent again in the same turn.

A role with `extend_calls` gets that many calls more at the limit, if one of the last 20 calls made **progress**: it recorded evidence that the ledger did not have, or took a screenshot that had changed. Such an extension never takes the limit past twice its first value.

A second watch ends the turn of a worker session that runs in circles, which is the limiter `stall` ([`sessions.md`](sessions.md#limiters)).

| Tools | Count against the limit | Are watched |
|---|---|---|
| `handback`, `verdict`, `write_deliverable`, `record_report`, `record_summary`, `skill_list` | no | no |
| `record_finding`, `record_cred`, `record_outcome`, `record_lead`, `record_cleanup`, `record_fixture` | no | yes |
| every other | yes | yes |

The records in the second line are free so that a session at its limit can still write down what it found.

*In the code:* `mcp/budget.py` (`ToolBudget`, `StallWatch`), `state/progress.py` (`gained`), `config/defaults.py` (`ROLE`, `limit`).

## The reply

A result holds more than the tool's own text. Before it stand the steers that wait for the session, each block closed by a line that ends it. The planner's steers and a review's feedback have blocks of their own, so the model can tell who speaks. The operator's block also carries what the harness has to say: its own steers and notices, decided gates and the news from the host's other rows. If a tool's output contains such a marker, the harness rewrites it, so a target cannot pose as the operator.

After it stand, in this order, what changed of the settings and the scope since the session was last told, a line when the same call came back with the same result for the third time in a row or more, and how many calls are left once 80 % of them are used.

A steer counts as delivered when the result that carries it goes back. If the call is cancelled, the steer waits for the next one. The same holds of a message that the planner reads on its way ([`sessions.md`](sessions.md#the-planners-session)).

A long text is cut to the session's result budget, 8,000 characters unless the kind of work raises it. A few tools, such as `skill_load`, are never cut (`mcp/registry.py`). A job's full output stays in the pod, and a cut result says how to read the rest or how to narrow the call. A call of a tool that takes `max_chars` can ask for more or less with it, up to the limit of the kind of work, or up to the session's own budget where that is larger.

*In the code:* `mcp/worker.py` (`_steer_block`, `_clipped`, `result_budget`), `mcp/results.py`, `mcp/budget.py` (`ToolBudget.note`), `coordinator/inbox.py`.

## Records

A worker writes to the ledger through typed tools, such as the `record_*` tools, `ingest_file` and the requests. There is no tool that takes an event. The harness also writes in a worker's name, among others when a guard opens a gate or records a use, when a pipeline is started and when the end of a job is read ([Auto-ingest](#auto-ingest)). A reviewer writes nothing itself. Its verdict goes to the coordinator, which records it.

Each record of the `record_*` tools, `ingest_file` and the auto-ingest goes through `mcp/recording.py`; the requests and the guards apply their own events. The events of a call are one write, so if the ledger refuses one of them, none is recorded. Where the entries stand for themselves, as in a list of hosts, each is admitted alone and the reply names those left out. The same place notes whether the record was progress. A session that has ended writes nothing.

A host's record takes the `addresses` of its own interfaces, each with or without its prefix length. The address the host is recorded under and special ones, such as loopback, are left out without a word, since every listing holds them. An entry that gives a network there is refused. What the field decides is told in [`gates.md`](gates.md#mapped-hosts).

A text that a model writes for a reader, such as a reason, a claim, a question or what a session saw, takes up to 1,000 characters, one limit for all of them. It is recorded whole, and a brief or a lens that lists many of them cuts each. Some texts keep a shorter limit of their own, because every prompt of a target prints them whole or because they are compared as a key: a goal, a limit's sentence, a dead end's condition, a precondition, a short name, a place in the code, a path. A text over its limit is refused, and the call says so. Only the reasoning of a review and the reason of an install request are cut instead, with a mark at the end.

What the ledger accepts from whom is told in [`ledger.md`](ledger.md#who-records-what). The inventory of a wide scope is described there too ([The inventory](ledger.md#the-inventory)).

*In the code:* `mcp/recording.py` (`recorded`, `recorded_each`), `mcp/tools_ledger.py` (`RECORDS`), `state/fold/registry.py` (`WORKER_KINDS`), `state/models.py` (`SAID_MAX`).

## A finding's proof

A finding can cite a proof: a **marker**, which is a short text, and where it stands. That is the output of a job (`exec_marker`), a file under `evidence/` (`evidence_file`), or an exchange of the web history (`exchange`). Before `record_finding` records anything, the harness looks for the marker there. The proof is `checked` when the marker is found and the tests below hold, and otherwise only `claimed`, with the reason.

`checked` means that the output of a command of this engagement holds the marker. It does not mean that the finding is right, which the reviewer judges. A file counts only as the job that wrote it left it. The harness records its digest when it sees the job end. A file that was changed since, or that holds what a worker wrote with `write_file`, is only `claimed`, and so is a job that nobody waited for. The digest is compared again when the draft goes to review, when it is accepted and at close-out.

An exchange is cited by its id, for a host the session's scope holds. The marker has to stand in the answer: its status line, its headers or its body with gzip or deflate undone. The harness then copies the exchange to `gateway/kept/`, where neither the pod nor the gateway writes, and the digest is that copy's, so the proof stays when the gateway drops the original. An `effect` names as its control an exchange that had ended before the proof's was sent, and whose answer was kept whole and lacks the marker. An exchange that has left, one that was never opened and a body that was not kept leave the proof `claimed`.

A proof also states what it shows: that the flaw was `reached`, that the target `accepted` the input, or that it had an `effect`. The harness checks only the last. An `effect` needs a control, an earlier job of the same engagement whose output does not hold the marker. Without one that holds, the proof is graded `accepted`. Whether that control was the same request without the flaw is for the reviewer to say. The grades are explained in [ADR-0021](../adr/0021-a-proof-states-what-it-shows.md).

When the proof is a value the handler plants, for example the name of a test object, `proof_marker` gives it a fresh one.

`roe.proof_floor` names the lowest severity from which a finding without a checked proof is refused. Unset, the kind of work decides: `high` for a pentest, an external surface, a red team and a bug bounty, and none for the others. At any severity, a checked proof is also needed to turn a lead into a finding, and for any finding of a picked host's scout.

*In the code:* `mcp/proofcheck.py`, `mcp/tools_ledger.py` (`_finding_tool`, `LedgerTools.proof_marker`), `exec/service.py` (`ExecService.job_wait`), `coordinator/reviews.py` (`Reviews.proof_held`).

## A finding's fix site and cited code

On a row that has a repository, `record_finding` compares what the finding says about the code with the code itself. A row has one when it is a repository, one of its audit surfaces, or a target whose scope entry names its source code. Two things are compared:

- The **fix site**, `path:function`. The file has to be in the repository and has to define that function.
- A **quoted block** of the draft whose first line is a comment with only a path and lines, such as `// src/app/auth.py:40-52`. The lines have to be those of the file. Whitespace and characters outside ASCII are not compared.

If one does not hold, nothing is recorded, and the refusal names the path, the function or the line. It never shows the file's text.

The repository is read where it lies in the pod: the directory the operator placed there, or a clone right under `/workspace` whose origin is the repository. A path that is a link, or leads out of the checkout, is refused.

*In the code:* `mcp/codecheck.py` (`check`, `checkouts`, `read_files`), `state/tracks.py` (`repository`).

## The gate census

A missing authorization check leaves nothing to search for. `gate_census` therefore counts, for each file of the audited repository that takes requests, how many authorization checks it holds and how many places where it writes. A file that writes and checks nothing is where to read first, unless the census counted no check in any file. It also counts dangerous calls of several classes, such as command execution, over the source files it reads. The directories of tests, dependencies and build output are left out, and files over 512 KiB. One census reads 4,000 files at most and says when it stopped there; a call for one directory reads the rest.

What counts as a check or a write is a table per language and framework. A project's own checks are in no table. They count once a worker recorded them on the map as `authz-idiom` facts. The count is of text and not of meaning: a check in a comment counts, and one that always passes counts too.

Each file belongs to a business module, named by the route prefix it declares, when it declares exactly one, or else by its directory. The coordinator reads the same census when it proposes the audit surfaces of a repository ([`tracks.md`](tracks.md)).

*In the code:* `mcp/census.py` (`STACKS`, `SINKS`, `module_of`, `own_idioms`), `coordinator/seeding.py`.

## A handler's brief and its lookup

A handler's first message holds what its stage needs and not everything the ledger knows of the row. Some sections are sent whole to every stage. Others hold only what concerns the facets the stage works on, and a third kind is never sent. Near its end the message lists the sections it left out, each with the number of its rows. A long section that is sent may itself be cut, and says there how many rows it leaves out. The stage of the deeper look also reads which places of the host already have an open lead or a finding, each with its id and its topic, so that it asks only the other questions there.

`row_read` returns any section whole, a page at a time, and with `subject` only the lines that name it. It reads the session's own row and no other.

Which section is of which kind is a table in the code. A section that a guard depends on, such as the accounts the row may use or the cleanup it owes, belongs with those that are always sent. What a row's facets are, and what closes one, is told in [`stages.md`](stages.md#attempts-and-facets).

*In the code:* `state/views/spawn.py` (`SECTIONS`, `stage_brief`, `row_page`), `runtime/prompt.py`, `mcp/tools_ledger.py` (`LedgerTools.row_read`).

## Pipelines

A pipeline is a file of `content/pipelines/`. Most hold a fixed sequence of commands that the harness fills in and runs as one job; the two that search a service with a key begin with a call magi-core makes itself, and one of these has no command at all. A session names the pipeline, what it is about and, for one that runs as an account, the file of the recorded session; nothing else it writes reaches the command line. The harness builds the input from the ledger and puts each item to the scope check. What a pipeline may contact is told in [`scope.md`](scope.md#what-a-pipeline-contacts).

Who starts one depends on the pipeline:

- The harness starts those that a declared step of a row names. One that works a single host and runs as nobody starts in no other way ([`stages.md`](stages.md#the-first-look)).
- A handler starts those that run as an account. It names the recorded session, and the start is a use of that credential, checked by the account and credential guards. The one that compares accounts uses a session of each account it compares: refused one of them, it does not start and records none.
- A scout starts the others, each on a row none of whose steps names it, such as a range that is split into its hosts, or one of a kind of work that lists no such step. The scout of a picked host has no pipeline tools.

Each start is recorded as a run on the row, and so is its end once a worker or the harness has seen the job end. Where a third-party source needs a key, the key reaches neither the pod nor a worker, whoever starts the pipeline. What the call came to stands in the journal, and in the run's record too when the pipeline has no commands.

A pipeline that tries default logins runs only as `roe.scan.default_credentials` allows, and where that says `gated`, once for each approval ([`gates.md`](gates.md#the-pipeline-gate)). How often it may try one account at one service is the target owner's `account_logins`: twice on a client's and a program's target, without a bound on a lab's and the operator's own. Under a limit on logins ([above](#the-login-guard)) one account name gets no more tries at a host, over all its services, than the limit leaves the account with the most. A template past that or of a reserved account is left out, and the run counts what it may send of one name for every account of the host, since only the pod's templates tell the names. Where no host has a try left, the run waits for a window that ends within the hour, and is refused for a longer one.

*In the code:* `mcp/tools_pipelines.py`, `exec/pipelines.py` (`Pipeline`, `run_input`), `exec/fetchers.py`, `coordinator/driver.py`.

## Requests

A scout that wants to ask a host something gives the request as data: method, address, headers, body. The harness writes it out and sends exactly those bytes. So what is checked, what the operator reads and what the target receives are the same text. No redirect is followed.

A call goes out at once when none of its requests holds a body other than a POST's empty object. Any other call waits for the operator, at a `check` gate, unless he already allowed that list, and only the scout of a host he picked may ask. Some requests are never sent and never asked about: a write by its method, an upload, a sign-in, a GraphQL mutation, a header that holds a key, a recorded credential and the common attack forms (`refusal` in `exec/requests.py`).

Every request of the call is checked before the first is sent. If one is refused, none goes out. The scope is asked of the host in the address or, where the request gives an address to connect to in its place, of that one. The name is then what the request says: it may be one the scope does not declare, but not one that is excluded or held back. The answers are kept under `evidence/requests/`, each with its request above it. `lookup` asks the pod's resolver for a record of a name in scope as for a command, or the `PTR` of an address. It takes the same rate limit, asks nobody and keeps no file under `evidence/requests/`.

*In the code:* `mcp/tools_requests.py`, `exec/requests.py` (`refusal`, `Request`, `FORMS`).

## Published checks

`run_check` runs one of the templates that nuclei ships, by its id, on the hosts a scout names. The harness reads the template first. It refuses one that signs in, uploads, writes by its method, holds a secret or needs a callback, one that the scan policy never runs, such as a fuzzing template, and one that it cannot judge. One that sends a body, or any POST, waits for the operator, and only the scout of a host he picked may ask.

The text that was read is the text that runs. The job compares its digest before nuclei starts, and nuclei runs only that file and only while its maker's signature holds. The operator's answer names the digest too. It stands for that text on each host named, for every row, so a template that changed by one byte is a new question.

The answers land under `evidence/checks/`, and the matches are ingested as those of any job.

*In the code:* `mcp/tools_checks.py` (`CheckTools.run_check`, `ask`), `exec/checks.py`, `exec/programs/sends_login.py`.

## Auto-ingest

When a handler or a scout sees one of its jobs end, or the harness that of a pipeline it started, the harness reads what the job left and records it without a call of a worker. It reads the job's output and the files under `/workspace/recon/` that changed while the job ran. `exec` waits for its command as `job_wait` does, so a command that ends within the call is read by it, and a longer one by the wait that sees it end. A file whose first bytes show a known format is parsed. It takes the latest 50 files at most, and none over 16 MiB unless the file is an [artifact](#artifacts). Another worker's job is not read.

What is parsed becomes **observations** only: hosts, ports, facts, components, directory objects, shares, logins and inventory entries. It is never a finding or a credential ([ADR-0011](../adr/0011-tool-output-is-parsed-into-observations-at-call-end.md)). A fact that a host already has as its latest, and a directory object or a share that would change nothing, are not recorded again. An inventory entry is, and the ledger merges it; so is a fact of a pipeline's run, unless a run of that pipeline said the same before. A handler's job records hosts and shares of its own row only, the other addresses its host holds among them. On an engagement that gates secrets, a part of an observation that looks like a secret is cut out and the rest is kept.

The ledger takes these observations one by one and leaves out what it refuses. Where something was recognised, one `ingested:` line in the result of the call says what was recorded, and an entry in the journal says what was dropped or could not be read. A failure here never fails the call: the session's next wait on the job reads it again, until three have failed. Beside the observations it records which files were kept as artifacts and the endpoints that the API descriptions a pipeline found list, and last, if the job was a pipeline's and nothing of the ingest failed, the end of its run.

`ingest_file` reads one file that the worker names. It is one write, so when the ledger refuses one of the observations none is recorded. It also takes hosts of other rows. What it left out for another reason, such as a part that looks like a secret or a host the scope does not take, its reply names.

*In the code:* `mcp/autoingest.py` (`job_ended`, `prepared`, `cut`), `mcp/tools_ledger.py` (`LedgerTools.ingest_file`).

### Artifacts

Some outputs are too large for the ledger, such as a list of archived URLs or the results of a secret scan. The harness copies such a file whole out of the pod, or takes it from the source magi-core asked, and keeps it as an **artifact** ([ADR-0033](../adr/0033-bulk-tool-output-is-an-artifact.md)). Rules for its kind select a few observations from it, and each points back to the file. A file over 256 MiB is not kept.

| Kind | What the file is | What the ledger gets of it |
|---|---|---|
| `url-list` | URLs, one a line, from a web archive, a crawl or a search service | the URLs worth a look, such as a backup file, and new host names in scope |
| `trufflehog-json` | the results of a secret scan | each result, without the secret's value, up to a limit for one repository or host |
| `github-code-search` | the hits of a code search for a client's names | new host names in scope |
| `spider-plus-json` | the readable files of a host's shares | the files worth a look |
| `bloodhound-zip` | a collection of Active Directory data | the domains, their counts and what gives privileges |
| `table` | the lines a pipeline lists under column names | the number of lines, and of each word of a `state` column, in the artifact's own record |

`artifact_query` reads what the ledger did not get. It lists the artifacts, or returns the entries of one, for a host and a piece of text, 50 a page and only on hosts in scope, but for what a secret scan found in repositories on GitHub. A BloodHound collection it only lists. `bloodhound_load` loads a collection file, by its path in the pod, into a BloodHound there, and `bloodhound_query` asks it. A query cannot change the data or contact anything. That BloodHound holds the collection whole, free text and password attributes included, with whatever any session of the pod loaded into it. What both show is what the tool printed or the collection holds, a secret in it included.

`web_history` reads what the pod already asked of the web, as its gateway recorded it ([`operator.md`](operator.md#the-web-history)). It is held to the session's scope, and shows what passed as it passed.

What the harness itself reads of a collection has bounds on its size, its files and its objects, but a very dense one can still take about 1.3 GiB of memory, and two at once their sum. The stack gives magi-core no memory limit, so on a host that runs short the kernel ends the process, and with it the runs in it, where a refusal would be expected.

*In the code:* `mcp/artifacts.py`, `mcp/tools_artifacts.py`, `mcp/tools_history.py`, `engagement/artifacts.py`, `ingest/artifacts.py` (`kinds`), `mcp/tools_bloodhound.py`.

## Parsers

Each format has one parser in `ingest/`. `FORMATS` lists them: the outputs of port scans, web scanners, certificate checks, name lookups, directory and SMB tools, and a few files that the harness's own pipelines write. `ingest` is the only way to call one. A parser is a pure function from the text of a file to observations. Some are also told what the file does not say, such as the account the tool ran as. If it yields any other kind of event, the whole file is refused. To add a format, write the parser and list it there. The auto-ingest finds it only once `sniff` in `mcp/autoingest.py` knows its first bytes too, or, as with a plain list of names, the job's command tells the format.

Text from a target is untrusted. A parser of directory data lets through only the fields it lists, such as identifiers, flags, dates and the operating system, and never free text such as a description field, where passwords are often found.

What a scan's record is about, for example an exposed panel, is not stored in the record. It is read from `content/families.yaml`, whose first matching row names the family. A new row therefore also changes how earlier records are read.

*In the code:* `ingest/__init__.py` (`FORMATS`, `ingest`), `ingest/directory.py` (`text`), `state/kinds.py` (`OBSERVATION`), `state/families.py`.

## Verdicts and documents

A reviewer gives its judgement with `verdict`, on one file of its review or on the coverage verdict of the row. It can judge nothing outside its review. A remark on another file goes into its hand-back. What each verdict leads to is told in [`reviews.md`](reviews.md).

A reporter writes a document with `write_deliverable`, under a name its assignment lists. The tool refuses a client's document that holds an internal name, such as the id of a finding or of a job, and one that holds the value of a registered credential; on an engagement that gates secrets it refuses a secret in every document. The refusal names the credential by its reference. The report text of the documents that are rendered from the ledger is recorded with `record_report` and `record_summary` ([`run.md`](run.md#close-out)).

*In the code:* `mcp/tools_ledger.py` (`LedgerTools.verdict`, `LedgerTools.write_deliverable`), `state/internal_names.py`, `engagement/deliverables.py` (`held`, `leak`).

## The hand-back

`handback` ends an assignment. What a role hands back is one table, `SHAPES`, from which the tool's schema and the last-turn prompt are made.

| Role | Hands back |
|---|---|
| handler | a summary, notes for the next session, the drafts to review, the coverage verdict or what it is blocked on or waits for, whether a model refused the work, and the next stage |
| scout | a summary, and what blocks it, with the host that began to refuse it |
| screen helper | a summary, and notes for the next screen helper on that host |
| cve helper | a summary, and the product it looked up |
| any other | a summary |

A hand-back that is refused records nothing, and the session can call again. The main reasons are these:

- **It contradicts itself.** A coverage verdict, `blocked_on` and `waiting_for` exclude each other.
- **It waits for nothing.** `waiting_for` is taken only when what it names can come: an account or a session that another row holds, a port the session was refused and another row still holds, or the decision of another row's gate.
- **It asks for an access nobody gives.** The gate policy denies such an ask, or the operator answered this one with `not provided`. The refusal names the record that takes its place ([`stages.md`](stages.md#a-blocked-hand-back)).
- **Something is owed.** A handler first settles the records of its row, and every role that uses credentials says what came of its own logins ([`stages.md`](stages.md#owed-records)). A session that is blocked, that waits, or whose model refused the work is let through.
- **A text that carries a decision is too long.** A cut could lose a condition at its end, so the session shortens it. A summary and the notes are cut instead, and the reply says so.
- **A text holds a secret**, on an engagement that gates secrets.
- **The scout of a picked host leaves leads without an end** and names no block. It is told once.

In the last turn, which a session gets when it was stopped, what it owes and the length of its texts no longer refuse the hand-back. Texts are cut, and what is owed goes to the next session.

A handler's gates for one step end with its hand-back, and the reply names them ([`gates.md`](gates.md#how-long-a-decision-stands)). What the coordinator does with a hand-back is told in [`stages.md`](stages.md#where-a-stage-comes-from).

*In the code:* `mcp/handback.py` (`SHAPES`, `record`, `_owing`, `handback_tool`), `state/obligations.py`, `state/access.py` (`unanswered`).

## Skills

The skills of `content/skills` are served by four tools. `skill_list` names them, `skill_load` opens a skill, `skill_ref` opens one of its references, and `skill_search` finds a term across all of them by section. A pointer in a skill's text to another file is shown as the call that opens it. A skill gives no permission: scope and gates hold whatever it suggests.

Material also reaches a session without its asking:

- The first message holds the skill that the stage names, and the references it names. A stage for which nobody named a skill opens on the pages of the services its row's map holds ([`stages.md`](stages.md#where-a-stage-comes-from)).
- A steer can carry a skill or references with it, from the operator, the planner or the harness. The operator gives them before the instruction, `/steer <row> --skill=<name> <text>` (also on `/steer!` and `magi steer`), and may add `--refs=<reference>`, repeatable, to send only those references of that skill. A steer of the harness leaves out what its session began the stage with.
- On a handler's row that works no class of its own, such as an internal host, the reply to a record can end with a **hint**. It names material about what was just recorded, such as a service or a product, that the session has not opened.

*In the code:* `skills/service.py` (`SkillsService`), `mcp/skillhint.py`, `state/triggers.py`, `runtime/worker_run.py` (`Runtime._material`).

*Read next:* [`roles.md`](roles.md), [`gates.md`](gates.md), [`scope.md`](scope.md).
