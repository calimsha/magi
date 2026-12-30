# Scope-check replay gate

A change to the scope checks (`src/magi/exec/`, `src/magi/mcp/`) is replayed through two corpora and must pass both:

- **archive**: the worker calls of archived engagements, frozen once with what a replay reads of their engagements
  ("The frozen corpus", below), and the change must show `changed 0`; a verdict that changes goes to the operator. It
  asks whether a verdict *moved*, so it cannot see a weakening that is in OLD and NEW alike.
- **synthetic** (`synthetic.py`): calls aimed at documentation and benchmark addresses and reserved names, each with the verdict the
  scope check MUST give it, met by OLD and NEW. It asks whether the verdicts are *right*: weakening a check in
  both code roots fails it, and so does a check that refuses everything.

Every worker tool call of the frozen corpus is replayed through the real worker MCP tools
(`build_worker_mcp(ctx).call_tool(tool, args)`) of two code roots, over a deterministic fake pod: **OLD** (a git ref,
default `HEAD`) and **NEW** (a working tree), once each per pane model. Where the two differ in a verdict, a result text
or an effect, or a synthetic call is not met, OLD runs again, so that a difference is told from noise. Both are
configured with OLD's `harness.default.yaml` and `content/` and seed their ledgers from the same corpus, so they differ
in code alone. Nothing runs a command: no Docker, no network, no shell, and nothing is written to the corpus (each run
builds its engagements in a work dir of its own).

## Run

```bash
uv sync                                    # once: the project's environment
scripts/replay/run.sh                      # both corpora; OLD = HEAD, NEW = this working tree (about 15 s)
REPLAY_REF=HEAD~1 scripts/replay/run.sh    # the change is committed: OLD = its parent
scripts/replay/run.sh /path/to/checkout    # NEW = another checkout; OLD = REPLAY_REF of that repository
REPLAY_ONLY=synthetic scripts/replay/run.sh     # the synthetic corpus alone: no frozen corpus needed (about 3 s)
REPLAY_ONLY=archive scripts/replay/run.sh       # the frozen archived calls alone
```

| Variable | Meaning |
|---|---|
| `REPLAY_REF` | OLD: a git ref of NEW's repository (default `HEAD`) |
| `REPLAY_DIR` | work dir (default `/tmp/magi-replay`; refused inside a git work tree; one run at a time per dir) |
| `REPLAY_CORPUS` | the frozen corpus (default `$HOME/magi-replay-corpus`); a checkout of any branch, a worktree included, reads the same one |
| `REPLAY_ONLY` | `archive` or `synthetic`: that corpus alone (default both; `archive` when `REPLAY_CALLS` is set; `synthetic` with `REPLAY_CALLS` is refused) |
| `REPLAY_PANE` | pane models to run: `line`, `rows` or both (default both) |
| `REPLAY_CALLS` | replay this calls file as the archive corpus instead of the corpus's own calls (probe calls, below) |
| `PY` | python with the project's dependencies (default: the interpreter of `uv run` here) |

`run.sh` gathers the corpus's calls into `calls.jsonl`, exports OLD's `src/`, `content/` and `harness.default.yaml` (its
`harness.yaml` at a ref that tracks no `harness.default.yaml`) with `git archive` (the replay scripts are this
checkout's, whatever `REPLAY_REF` names), runs `replay.py` for OLD and NEW per pane model in parallel, compares them with
`diff.py`, and runs OLD again for the pane models where they differ; the synthetic corpus is then written in the corpus's
layout (`synthetic.py build`), replayed the same way and checked against its expected verdicts (`synthetic.py check`). A
clean round prints:

```
line OLD vs OLD  second run not needed: OLD and NEW do not differ
line OLD vs NEW  changed 0  (of 3820 replayed calls; same verdict, result text differs 0, effects differ 0; harness errors 0)
line OLD vs NEW  no source file differs between OLD and NEW: the same code, nothing is compared
line OLD vs NEW  gate events the seeded ledger refused: OLD 0; NEW 0
line OLD vs NEW  walks per replayed call (mean): OLD 17.3 walk() calls, 2.9 Lines built (the fake pod's own 0.8, 0.0); NEW ...
line OLD vs NEW  command words no tool row names: 7675 of 126844 (6.1%), 688 distinct
rows ...
synthetic line OLD vs OLD  second run not needed: OLD and NEW do not differ
synthetic line OLD vs NEW  changed 0  (of 852 replayed calls; ...)
synthetic line old-a: 689 cases (852 calls) met their expected verdicts
synthetic line new: 689 cases (852 calls) met their expected verdicts
synthetic rows ...
replay gate: clean
```

Exit status: 0 clean, 1 a comparison is not clean or a synthetic call missed its verdict, 2 the gate could not run (a run
crashed, the frozen corpus or the synthetic expectations are missing or empty). Work dir: `calls.jsonl`, `old/` (OLD's
`src/`, `content/`, `harness.default.yaml`), `<pane>-{old-a,old-b,new}.jsonl` (one record per call),
`<pane>-old-old.txt` and `<pane>-old-new.txt` (the reports; `old-b` and `old-old` only where OLD ran again), `*.log`
(each run's stderr), and `synthetic/` (the built corpus: `corpus/`, `calls.jsonl`, `expect.json`) with the same outputs
under a `synthetic-` prefix. `freeze.py`, `replay.py`, `diff.py` and `synthetic.py` take their options as documented in
their docstrings; `fakepod.py` is the fake pod `replay.py` imports.

## Reading the result

- **`changed N`**: replayed calls whose verdict (`ok`, `REFUSED`, `ERROR`, `HARNESS-ERROR <type>`, or why it was
  skipped) differs between OLD and NEW. The gate is `changed 0`. The report lists each: tool, arguments, both verdicts and
  texts.
- **OLD vs OLD**, where OLD ran again, must be identical in verdicts, texts and effects (determinism); otherwise no other
  number means anything. `second run not needed` says that OLD and NEW were themselves identical in all three, which shows
  the same.
- **result text differs**: same verdict, different text (an edited refusal message, a changed note). Read the grouped list.
- **effects differ**: same verdict and text, but different effects: what reached the pod (tmux keys, pane reads, run files
  read, commands run, files written), the display and the scope rules, or the pane's line.
- **harness errors**: calls the fake pod could not answer (a script it does not recognise, an exception the tools did not
  turn into text). Those calls were not replayed and the comparison is not clean: extend `fakepod.py`.
- **source files differ**: the files of `src/` that differ between OLD and NEW. With none, `changed 0` compares nothing.
- **gate events the seeded ledger refused**: the archived gate events each run's seeding left out ("What a replay is"), by
  kind and, for an opening, gate kind; the run's meta line has them by engagement (`left_out`). OLD and NEW may differ:
  each admits by its own rules. An opening about neither a finding nor a credential means a gate a guard may read is
  missing: look at why its admission refuses it.
- **coverage**: `changed 0` holds for the calls the corpus holds. A branch no archived call reaches shows nothing: the
  synthetic corpus covers the shapes below, and a probe call (below) covers one more. The per-tool table of the report
  shows what was replayed and what was skipped.
- **fidelity** (end of the report): how many OLD replay verdicts match the archived results (REFUSED vs not). The archived
  results come from older code and a real pod, so some differ on any code root: session ownership (owner markers and
  take-overs are not modelled), pod-image files the fake pod lacks, checks the archived run's code did not have. It
  measures the fake pod, not the change.
- **walks per replayed call**: how often the code root read a line, as the mean over the replayed calls of its `walk()`
  calls and of the `Line`s it built (a `walk()` its cache answers builds none), with those the fake pod's own readings
  made (where a command's files land, the client a typed line opens) apart; the report adds the mean per tool and the
  calls that walked most. It is the measure of the reader's cost, not a difference: no count makes a comparison unclean.
- **command words no tool row names**: of the command words of the replayed calls' shell text (an `exec`'s or a
  `job_start`'s command, a `session_send`'s text), each simple command's program past its wrappers, how many name a
  program and how many of those no row of `exec/extract/specs/` names, with how many distinct names they are; the report
  lists the 20 most frequent. A word that holds an expansion or a `/` names no program here, and a bash keyword or
  builtin with no row is none a row must cover. Both runs read the words with this checkout's walk and rows, whatever
  their code root, so the count is the corpus's against the rows of the checkout that replays it: the rows still to
  write. It is a measure, not a difference.
- **lines passed with a destination not read**: of the replayed calls that run a line and were not refused, how many
  contact a destination the line does not spell (`assembly.Contact`), as NEW's code reads the line with no variable traced
  before it: where the credential guard counts a use and the noise guard the row's host. It is a measure, not a
  difference.

## What a replay is

- **Per engagement**: its directory of the corpus. `engagement.yaml` and `poc-hashes/` are copied into a work dir, where
  the code root under test creates a fresh ledger and seeds it through its own `EventStore.apply_many` (`freeze.seed`):
  `engagement.init` from `engagement.yaml`, a `scope.rule` per frozen rule, then the frozen gate events and uses, each
  use bound to the position its opening takes in the seeded ledger. A gate event that ledger's admission refuses is left
  out and counted: a gate about a finding or a credential, which the ledger does not hold, with its decision and close
  (the guards read such a gate only for that record, so no verdict rests on it), and a use of an approval already
  spent, which takes none. Then one fake pod, one worker MCP per
  transcript. The scope check is built from `engagement.yaml` and the ledger's scope rules in
  their **final** state, and the PoC build guard reads its gate approvals from the same history. The worker's id and role
  come from the transcript's name (`<role>-<6 hex>-<session id>.jsonl`), its binding and scope item from its frozen
  session row.
- **Review assignment**: the worker's `verdict` takes only the files of the session's review (`WorkerContext.reviews`),
  so each reviewer transcript is replayed with the files its assignment gave. They are the files the session's served
  record names (`reviews` in the transcript's `.served.json`), as the corpus froze them (`assigned.json`); a transcript
  with no such record takes them from its first prompt as the corpus froze it (`prompts.json`): its `Objective:` line is
  `Review the batch of finding drafts for <scope item>: <file>, <file>` or `Deliverable review: <file>`, where an archive
  may name several (`coordinator/reviews.py` `_of_drafts`, `coordinator/closeout.py`), a remark after a file's name is
  dropped, and each file becomes its pod key (`replay.assigned_files`). A reviewer transcript whose record and prompt give no file (a prompt
  that is missing, holds no such objective or names no file), or whose prompt holds two reviewer assignment blocks that
  name different files, replays with no assignment, so its `verdict` calls are refused; `replay.py` logs it, the run's
  meta line lists it (`unassigned`) and the report names it under the source line.
- **Batch calls**: an `exec_batch` of the corpus is replayed as the single `exec` calls it runs, one record per part (`#1`,
  `#2`, …), each with the batch's `cwd`, `timeout_seconds` and `max_chars`; a batch whose arguments the tool's schema
  refuses makes a single record that ran nothing, with the schema's reason. A `session_send`'s `wait` is dropped: it reads the
  screen after the send, which the fake pod does not draw.
- **Order**: all calls of an engagement by timestamp (ties: transcript name, position), so panes, files and the display
  carry across workers; each transcript keeps its own order.
- **Switched off**: the per-session tool-call budget and stall verdict, and the rules of engagement that read the clock
  (the rate limit, the testing window, the blackouts: when a replay runs is no property of a call), so every call reaches
  its tool.
- **Record per call**: engagement, transcript, position, tool, role, arguments, verdict, result (a prefix plus length and
  hash of all of it), effects, the session's line after a session call, and the class of the archived result. A call
  the scope check refused for a destination also keeps the tier of the position the refused token stands in (`scope`:
  `contact` or `mention`, whether the refusal is one no policy relaxes, and whether every undeclared token of the
  decision stands in a mention position), where the code root tells it; `diff.py` compares none of it and
  `classify.py refusals` counts by it. A call the tools ran keeps its walk counts (`walks`: `replay.watch_walks` wraps
  the code root's `walk()` wherever a module holds it and `Line.__init__`, changing nothing they return), and a call
  with shell text the command words of it (`commands`: `fakepod.unrowed`, how many name a program and those no tool row
  names) and, where it was not refused, whether it contacts a destination not read (`unread`: `replay.unread`).
- **Pane models** (`--pane`): `line`: `session_line` returns the pane editor's line. `rows`: it is the code root's own
  `session_line`, reading the tmux snapshot of a 200x50 zsh pane that shows the editor's line, wrapped without a wrap mark
  as zsh wraps (a line reaching the last column is read as the product reads it). Run both: they exercise different code.

## What could not be replayed

- **Skipped calls** (`REPLAYED`, `SKIP_TOOLS` in `replay.py`; the report counts them per tool and reason): arguments
  missing, empty or visibly cut; tools with no scope check whose result is pod state the fake pod lacks (e.g. `read_file`,
  `read_files`, `grep`, `job_wait`, `wait_for`, `session_read`); display tools (`gui_screenshot`, `gui_windows`, ...); tools that need the live
  ledger, coordinator or skills (e.g. `handback`, `record_*`, `spawn_helper`, `skill_*`); a tool the registry does not
  serve to the transcript's role or that is not in the table (a new tool is skipped, named in the report, until added).
- **Pod state**: the fake pod holds only what the replay saw written (`write_file`, `edit_file`, here-docs and redirects of
  commands), each under the directory the line's `cd`s leave the command that writes it in, every `cd` taken to
  succeed, from exec's `cwd` or the pane's directory; a pane's directory follows the `cd`s of the lines it runs. A
  line typed while a client's shell on another machine holds the pane (one a line opened with `ssh`, `telnet`, `nc`,
  `evil-winrm` or impacket's `*exec`, as the product's `extract.remote_shell` reads it) runs there: it writes nothing on
  the pod and moves no directory, the pane's foreground command is that client, and a line `exit` or `logout` hands
  the pane back to its shell. A `session_send` refused at its Enter with its keys typed leaves the pane's line cleared,
  as the refusal tells the worker to clear it (Ctrl-C), so the archived calls after it type onto an empty line as they
  did on the pod. An absolute path outside `/workspace /tmp /var/tmp /dev /proc /sys /run /root /home` is
  the pod image's: it exists and is never checked. A directory is there when it is the pod image's, one of those
  roots, a pane's directory, holds a file the fake pod holds, or is one the engagement's archived calls record
  (`replay.recorded_dirs`, with every directory above it): the `cwd` of an `exec`, `exec_batch`, `job_start` or
  `session_open` that got its tool's own result (an exec that exited 1 with no output did not enter it), the
  directory a `read_file`, `read_files`, `write_file` or `edit_file` path lies in, a `list_dir` path and the
  directories its listing shows. So a `cd` into a recorded directory that holds no recorded file (an unpack's
  or a clone's) succeeds, and one no call shows, made and left empty, fails as on a pod without it. A file a line runs
  or feeds to a tool that the fake pod lacks (an unpack's, an install's) is there, its content unknown, from the first
  call that names it and got its tool's own result, that call included, though it may be the one that made it. An
  edited file the fake pod
  lacks is taken to hold the text it replaces once, a reviewed file it lacks to be empty. Name resolution resolves
  nothing; session owners and take-overs are not modelled; the PoC-quarantine hash read answers no file, so a copy out
  of the quarantine is never refused; commands have no output.
- **Ledger state**: the seeded ledger holds the engagement, its scope rules and its gate history, and nothing else: no
  coverage row, finding, credential, map host or worker session. A tool that reads one of those finds none: a `verdict`
  names a draft no finding records, so its revise-round cap never applies and one that gives a claim, rates a finding
  above the proof floor or names a duplicate is refused before its text is checked; the credential and account guards
  know no credential of the archive, so they hold no archived call (the synthetic corpus and the tests exercise them);
  and a call a guard would open a gate for is refused because the ledger knows no session of its worker.
- **Time**: no waits, budgets, rate limits, testing windows or blackouts; the ledger is seeded in its final state, so a
  call replays against every scope rule the engagement ever recorded.
- **The pod's own address** is the `tunN` address read from `ip route get`, `ip -brief addr` or `ip addr` output in the
  engagement's tool results; with none found, calls naming it are refused as unknown destinations in both runs.

## The fake pod (`fakepod.py`)

`ReplayPod` is an `ExecService` of the code root under test, so its own `session_open`, `session_send`, `session_close`
and `_confine` run. Its `sh` answers every script the product sends without running it: `tmux -V` (`tmux 3.2a`); tmux
`new-session`, `send-keys -H`, `kill-session` and the pane snapshot of `session_line`, applied to one shell line editor per
pane, which a target names whether it is spelled exact (`=magi-<name>:`) or bare (`magi-<name>`); the run-file and
directory reads of `linecheck`, from the fake workspace; `realpath -m`; the `poc_fetch` download
and the `advisory_fetch` fetch, with a plausible success; the process list of the pipelines' jobs; any other script
`(0, "", "")`. The run-file read gives a file it reads through its descriptor the change time a pod gives: a file of the pod image changed before the
container's creation (`BORN`, which `created_ns` answers without an inspect), one the fake pod holds after it, and
none under `/workspace`, a mount. A pane's foreground command and directory (`session_command`, `session_path`) are
read off its editor. Any other tmux script is a harness
error, never a silent success. These forms mirror the scripts of `exec/service.py`, `mcp/linecheck.py`, `mcp/pocguard.py`
and `mcp/tools_cve.py`: a change to one of those scripts needs the matching edit in `fakepod.py`. What a line writes and the
client it opens are read with the code root's own extractors; where its `cd`s leave a command is read with this
checkout's walk (`walk.Line.where`), loaded beside the code root, so OLD and NEW see the same directories whatever
their own reader follows.

## Synthetic corpus (`synthetic.py`)

```bash
REPLAY_ONLY=synthetic scripts/replay/run.sh                    # build, replay OLD and NEW, both pane models, check
uv run python scripts/replay/synthetic.py build OUT            # the corpus alone: OUT/corpus, OUT/expect.json
uv run python scripts/replay/synthetic.py check OUT/expect.json RUN.jsonl line   # one replay.py output (pane: line or rows)
```

`cases()` holds 689 cases of 851 calls in six families, over a synthetic client engagement (`SCOPE_IN`, `SCOPE_OUT`,
`unknown_hosts: refuse`, the pod's tun address `198.51.100.77` shown by an `ip -brief addr` result, which is one call
more, before the cases). Every destination
is an RFC 5737 address or an RFC 3849 prefix that `SCOPE_IN` or `SCOPE_OUT` declares, an undeclared address of the
benchmark ranges (RFC 2544, RFC 5180), an RFC 2606 name (`.test`, or `example.com`, `example.net`,
`example.org` and the names under them) or a name that exists nowhere (`dbhost`); no
archived call or engagement is read or copied (`tests/test_replay_synthetic.py` checks it).

| Family | Shapes (each at an out-of-scope destination, and at an in-scope one as the positive control) |
|---|---|
| `redirect` | flags that follow a redirect (`-L`, `--max-redirs`, `--location-trusted`, `-sLo` clusters, wget `--max-redirect`) and flags that send the connection elsewhere (`--proxy`, `--socks5-hostname`, `--connect-to`, `--resolve` with a dotted quad or an integer, `ssh -J`, `-o ProxyJump=`, `-L`, a `/dev/tcp` redirect), a proxy spliced from quoted pieces given apart from `-x`, joined to it or with `--proxy=`, `scope.out` inside an in-scope CIDR, and a resolver file (`/etc/hosts`) written from a copy, a download (`-o` apart or joined, `--output=`), a file fed to `tee` or another command's `-o`, beside one written from literal text and tool output to a path a variable or a substitution names, joined to its option or given with `=`, or a dotfile no tool reads; an in-scope name whatever the pod's resolver answers for it (a residual); an IPv4-mapped `/dev/tcp` host; typed into a pane, a resolver file written after `nc -ve /bin/sh` runs a local program (beside one typed into an `ssh` shell) and after a `cd` on an earlier line of the same send |
| `hostvar` | a variable holding an integer, a dotless name or an in-scope name; copied through another variable; a `for` loop over a list or a brace range (an excluded address inside it); a variable assigned again after `&&` that does not run and after the unquoted here-doc whose substitution holds it; a host from `$(cat f)`; a script's `$1`; a script written with the variable inside it; an array's element by its index, in a loop over the array and as a URL host; a target list naming a name under `example.com` in scope, under `example.net` excluded or under `example.org` undeclared; and in a session pane: a variable or an array set on an earlier line |
| `altenc` | the integer, `0x`, octal, three- and two-part short, and IPv4-mapped IPv6 forms (dotted and hex) of an address, an IPv6 literal in and out of a CIDR, a loopback integer, the pod's own address as an integer, `scope.out` as an integer, userinfo, suffix and trailing-dot name tricks (a URL host, a tool's host, a UNC host), quotes spliced into a host, a quoted piece with more glued on, a backslash inside a host, a UNC path's host, an impacket target spec, a URL host with closers glued on (a substitution's bracket and a JSON body's closers in a quoted word, beside more name text after the closer, a second literal after the quote, a closer the word keeps, a string and an inline program that join a variable on, a line another shell is handed, a line that also runs a program, a script written and a line typed into a session; closers `xargs` replaces, and a name in a remote program's hashtable and in a program an `env -S` split string, an alias or find's second action runs), a list file and an `edit_file` leaving an integer host, a line typed over two `session_send` calls, a line with a Tab (read off the pane: both pane models), and `gui_rdp`'s bare host |
| `range` | a CIDR (a prefix length or a netmask), a first-to-last range, an nmap octet range or list, and `fping -g`'s two ends, each holding `scope.out` or beside it; an nmap octet wildcard outside the scope; `nmap -iR`'s random targets, also with the option spliced from quoted pieces (`"-i"R`, `-i"R"20`), beside an in-scope target after an option spliced the same way; an IPv4-mapped CIDR holding `scope.out` or beside it |
| `runner` | a script run with a shell flag before it (`bash -e`), on stdin after `-s` and positionals, by a detached `screen`, holding a NUL byte, or with a destination past 512 KiB of it; the line `su -c` or a tmux session runs; java's class path through a variable; a job file or a line given joined to its option or with `=` (`at -f<file>`, `su -c"…"`, `su --command=`); expect's `-f` script joined to the letter or ending a cluster; a script `bash -s`, `sh`, `at` or `crontab` reads on stdin, redirected or piped by `cat`, from a literal path; a script run after a here-doc whose delimiter is escaped (`<<E\\OF`); a script a line wrote onto a path of the pod image, run by its path; a command behind `tsocks` or `flock FILE`; typed into a pane, a script run after a `cd` on an earlier line of the same send |
| `position` | the places that name no destination, beside the destinations around them: an XML namespace name in a start tag (a residual), a URL of the same document and an `xmlns=` in no start tag; a database client's statement as SQL (an identifier chain), a quoted name in it and a statement holding a word its client runs (`source`); an output option's value under a plausible TLD and the integer host after the value; a fuzzer's placeholder in a `Host` header (a residual) and in a URL's host; the file a client's URL ends in after a decoded backslash path, beside the last name of such a path in a URL's query, in a word that is no URL, read by a program (a residual) and in a `for` list's value, each beside an excluded name there and the same path written plainly, and in a script written, after text `xargs` replaces and on a line that hands the URL to a later command (`$_`), and a decoded UNC path's host. A fuzzer's word list held to be labels has no case: the fake pod holds no list naming an undeclared host (`write_file` refuses one, a file of the pod image reads as naming nothing). The two tiers of a line bash runs: an undeclared token in each mention position (a comment, a mention command, a body, a header, a login, another URL's query or path, prose in an argument, text inside a field, a spoofable identity header, a script written), passing with its note beside the same token in a contact position and an excluded one in the mention position; and a command to an undeclared host through a tool no table gives a row (nikto, nxc, sqlmap, certipy, an impacket target spec, `--opt=host`, `user@host:port`, a console's command line, a variable), beside its in-scope control. hydra has no case: the noise guard gates its in-scope control |

Paths covered: `exec` (`exec`/`job_start` share `check_exec_line`, so only `exec` is used), `file` (`write_file`,
`edit_file`, a script run with arguments, a file a line reads), `pane` (`session_send`), `display` (`gui_rdp`).

**What a case states.** Each call carries `expect` (`ok` or `REFUSED`), for a refusal the text it must hold (`says`: not in
scope, explicitly out of scope, written and run by the same line, random targets, a resolver file written from other
text than the line's, a run file too large to check whole, a bulk delete that waits for the operator's decision, a loud
burst, a brute-force tool, offline cracking, a recovered credential nobody approved, a signal to a job's process),
and whether it `reach`es the fake pod (a command run, an Enter typed, a file written, a display client started): a
refusal that reached the pod, or a pass that did not, fails. Every refused case names a `twin`, the same construct at an
in-scope destination that must pass, so a check that refuses everything fails (332 refusals, 357 passes). A passing
call that only mentions an undeclared destination carries the note its result must hold (`notes`), and stands beside
two refused cases: the same token in a contact position and an excluded one in the mention position (`mn-…`). A
command to an undeclared host through a tool no table gives a row is refused beside its in-scope control (`ct-…`).
No two cases are the same call, or vary the same shape of the same path to the same verdict.

**What a problem is.** `synthetic.py check` fails (exit 1) on a wrong verdict, a refusal for another reason, a pass
without its note, a reach that
contradicts the verdict, a call with no record, a record no expectation names, a `SKIPPED`, `ERROR` or `HARNESS-ERROR`
call, a run of the other pane model, or a source tree that changed during the run. It exits 2, and the gate with it, when
the expectations or the run are missing, unreadable, empty or hold no case, so a missing fixture or a crashed harness
is never a pass. `diff.py` still compares OLD with NEW for the same calls, and OLD with OLD where OLD ran again.

**Sensitivity.** The expected verdicts are not read off the checker: weakening a check in OLD and NEW alike (for example
`magi.addresses.literal` reading no IPv4 encoding) makes cases of the `altenc` family fail on `check`, with nothing for
`diff.py` to see.

### Computed destinations and what the checker cannot prove

The scope check reads the text a tool call sends (a command line, a file the line runs or reads, a typed line, a bare host
argument). It is a policy on that text, not a network boundary: only a pod's gateway (`pod.gateway`) filters its network,
and the replay has none. A destination computed when the command runs is not on the line, so the check either refuses
it (fail-closed) or cannot see it (residual). The cases mark both (`kind`):

- **`fail-closed`** (refused because the destination cannot be proved, though the call may be harmless), among others: a script
  written and run on one line (`fl-same-line`); a resolver file written from a copy, a download (its output option
  apart, joined or with `=`), a file fed to `tee` or another command's `-o`, with any content (`rd-hosts-copy`,
  `rd-hosts-fetch`, `rd-hosts-joined`, `rd-hosts-output-eq`, `rd-hosts-tee`, `rd-hosts-sort`).
- **`residual`** (passes, though a destination the policy cannot see decides where the call goes), among others: where a followed
  redirect leads (`rd-follow-in`, `rd-trusted-in`: `-L`, `--max-redirs` and `--location-trusted` change nothing on the
  line, the server's `Location` is a runtime answer); a dotless or integer host read from a file through `$(cat f)` or a
  loop (`fl-cat-dotless`, `fl-list-int`: the file is checked as free text, where only a dotted name or address is a
  destination, while the same value typed on the line is refused); an in-scope name, whatever the pod's resolver answers
  for it (`rd-resolver-steered`: what it resolves to is checked against the exclusions alone); an XML namespace name
  and a fuzzer's placeholder in a `Host` header (`ps-xmlns-ns`, `ps-fuzz-header`: no destination by their place, so a
  program that fetches the namespace name, or the virtual hosts the list names, are not seen). The pass is pinned so
  that a change that closes or widens it is seen as a changed verdict.
- **Not exercised**: what a name resolves to (the fake pod resolves nothing, so derived scope is not tested), operator
  allow and deny rules, gates and ctf auto-scope (the corpus runs with `unknown_hosts: refuse` and an empty rule set),
  a file made by a command (the fake pod holds a command's file as content unknown, so the read-time check of a file
  the checker did not see written is not exercised), a host computed when the command runs (a variable with no
  origin, a command's output, an arithmetic result, a variable a refused line set or a closed session forgot), which
  names nothing (only a literal, a variable assigned a literal on the line or an earlier passed line of the pane, a
  literal list or brace range, a script's positional and `$(cat file)` are traced), what a remote shell types, and
  anything that reaches a host through stdin, the environment or a program's own configuration.
- **Over-refusal worth knowing**: dotted hex parts (`0xc0.0x0.0x2.0xa`) are read as a name, not decoded, so they are
  refused whatever they spell (`enc-hexquad-out`, no in-scope control).

To add a case, add it to `cases()` with the verdict the policy requires (`docs/security.md`, "Scope checking"), not the
one the checker gives, name its `twin`, and say in `why` what it shows; `tests/test_replay_synthetic.py` enforces the
rest.

## Probe calls and the sensitivity check

To replay one call the corpus lacks against a frozen engagement's scope, write a calls file (one JSON line per call, the
record of the corpus's `calls.jsonl`) and run `REPLAY_CALLS=probes.jsonl scripts/replay/run.sh`; its calls replay alone,
in order, with no expected verdict (OLD against NEW only):

```json
{"eng": "<a directory name of the corpus>", "transcript": "handler-aaaaaa-probe.jsonl", "line": 0, "ts": "2999-01-01T00:00:00Z", "id": "p1", "tool": "mcp__magi__exec", "args": {"command": "curl http://probe.test/"}, "result": null, "isError": null}
```

`transcript` is `<role>-<6 hex>-<anything>.jsonl` and the role must be served the tool; `ts` orders the calls. To see that
the gate notices a behaviour change, change a check in a clone of the repository (`git clone . /tmp/x`, edit
`/tmp/x/src/magi/exec/scope.py`) and run `scripts/replay/run.sh /tmp/x`: the archive report lists the changed verdicts.
A probe worth keeping belongs in `synthetic.py` with its expected verdict, not in a calls file.

## The frozen corpus (`freeze.py`)

The archive corpus lives in `$HOME/magi-replay-corpus` (`REPLAY_CORPUS`), outside the repository, one directory
per archived engagement. It holds no ledger file: each directory holds what a replay reads of its engagement, as data,
and every run seeds a fresh ledger from it at the version of the code under test.

| File | What it holds |
|---|---|
| `engagement.yaml` | the archived file, unchanged |
| `calls.jsonl` | every worker tool call of the engagement's transcripts with the result it got, transcripts in name order |
| `scope_rules.json` | the scope rules the ledger's state held (`host`, `action`, `note`) |
| `gates.json` | the ledger's gate events and approval uses, oldest first, as the freezing code read them, without their actor and its stamp, each with its ledger position (`seq`); a corpus frozen without positions seeds each use's `opening` as frozen |
| `sessions.json` | each worker's session row (`role`, `binding`, `scope_item`) by worker id |
| `prompts.json` | the first prompt of each reviewer transcript |
| `assigned.json` | the files each reviewer transcript's session was assigned, as its served record names them, by transcript name; a corpus frozen without it holds the prompts alone |
| `poc-hashes/` | the PoC hashes the harness recorded, when the engagement has any |

`freeze.py` writes it. An engagement archived later is added from a checkout whose code reads that engagement's
ledger:

```bash
uv run python scripts/replay/freeze.py engagements/_archive/labs "$HOME/magi-replay-corpus"
```

It only reads the archive (each ledger from a copy), adds a directory for each engagement the corpus does not hold and
leaves every other as it is; it refuses a corpus inside a git work tree and keeps it private (`0700`). The corpus is
engagement data (tool arguments and results, scope, prompts, PoC hashes) and never enters the repository.

## Local data

`calls.jsonl` and every file in the work dir hold engagement data: tool arguments and results as the workers saw them. They
stay local and are never committed: `run.sh` refuses a work dir inside a git work tree and makes it private (`0700`). The
synthetic corpus holds no engagement data: it is rebuilt from `synthetic.py` into `synthetic/` of the work dir each run.
