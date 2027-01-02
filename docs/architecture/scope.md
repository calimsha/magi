# The scope check

A worker's commands run in the pod, the engagement's container, or beside it in the [side container](pods.md#the-side-container). Before a call runs, the scope check reads the destinations it names and decides each against what the engagement declares as in scope. It lets a destination through, refuses it, or refuses it until the operator decides; in a self-scoping mode it can also take a new host into scope.

![What a call passes before it reaches a target: the check of what it names, the pod or the side container, the gateway](../images/scope-check.svg)

It is a policy check on arguments. It stops a model from aiming a tool at the wrong place, and it is neither a network boundary nor a defence against an adversary: a host that a program computes or that a payload encodes escapes it. The pod's network is filtered only where the engagement sets `pod.gateway: enforce`: a gateway then refuses what the check did not see ([ADR-0065](../adr/0065-the-pods-network-is-filtered-by-a-gateway-whose-rules-come-from-the-ledger.md)). What the check guarantees and what it misses is stated in [`../security.md`](../security.md).

## Scope data

Scope is typed data in `engagement.yaml`. `scope.in` and `scope.out` hold entries of eight kinds, and the file of a kind of work lists the kinds its `scope.in` takes.

| Kind | What it covers |
|---|---|
| `host` | that name or address alone; a bare dotted name is read as one, and a wildcard is refused at load |
| `cidr` | every address of the network |
| `domain` | the name and every name under it, written `x` or `*.x` |
| `ad_domain` | the same names, for an Active Directory domain given by its DNS name; it is no target, and its machines are entries of their own |
| `url` | the name or address in its value, on any port and path, and no name under it |
| `local_instance` | the same, for a loopback address or one of `10.77.0.0/16`; the only live target a code audit takes |
| `asn` | nothing, until its prefixes are recorded as `cidr` entries |
| `repo` | no host: a git URL, or a `/workspace/<path>` already in the pod, which is audited in place |

A `repo` entry can name the commit audited, in its `commit` key or as `@<commit>` on the command line. Without one, the head of the default branch at the first clone is kept for the whole audit.

`magi scope expand` finds the prefixes an `asn` entry announces. It runs from the host's CLI alone, since it asks public registries, and their answers decide nothing: a prefix joins the scope only when the operator names it, or takes all those registered to the system's own organisation. The `cidr` entries it adds are linked to the `asn` entry, and a prefix withdrawn later stays until the operator removes it.

`magi scope import` turns a list of hosts into one `host` entry each. It refuses a line that names no single host, by its number, and takes the others.

**Operator rules** allow or deny a destination beside the entries, as `scope.rule` events. The operator makes one by answering a `scope` gate or with `magi scope rule`. The coordinator makes its own for a closed host and, in `ctf`, for a host taken into scope. A rule names a hostname, a `*.x`, an address or a network. A deny wins over any allow and over `scope.in`. A rule the operator makes is written into `engagement.yaml` too, an allow in `scope.in` and a deny in `scope.out`.

**Closed hosts.** The coordinator denies hosts of its own accord in one case: a host that had answered begins to refuse the run. It closes that host and those that share one of its addresses, or its CDN or web application firewall, by deny rules in the ledger alone. From the next call no worker's command and no pipeline contacts them. What was recorded of them stays readable, and a pipeline that only looks names up may still ask the resolvers for theirs. The operator opens the group by removing the rule of any of its hosts, and one host alone by allowing it.

**Login-only hosts.** `scope.login_only` lists hosts the workers reach to log in and never test, such as an identity provider. Commands reach them, and nothing else comes of them: no row, no placement, no probe and no scope entry, even when a gate that names one is approved. `scope.out` and an operator's deny still refuse one. A file that lists the same host in `scope.in` is refused at load.

Every comparison reads an address in one form. An IPv6 address that stands for an IPv4 one, mapped or through the `64:ff9b::/96` translation prefix, is that IPv4 address, and a zone such as `%eth0` is dropped. A destination may be written in any form a tool accepts, short, octal, hexadecimal, or as nmap's ranges. The host of a URL, of `user@host` or of `host:port` is read in one place as well, and text that names no readable host is refused.

*In the code:* `addresses.py` (`entry_term`, `covers`, `address`, `hostname`), `engagement/models.py` (`ScopeEntry`), `engagement/loader.py` (`edit_engagement`), `commands/expansion.py`, `state/closures.py`, `exec/scope.py`.

## Live reading

A running session holds no scope of its own. Its tools start from the scope and the settings the ledger held as it was launched, and each call compares the position of the last change of either with the one it read. When one moved, the call reads both again before it decides. So an edit of `engagement.yaml` binds every session from the call after the coordinator recorded it. The first result under a change tells the session, once, what changed for its calls.

The operator's rules, the targets the scope order holds back and the run's depth are not behind that comparison: every call reads them.

When a change cannot be rebuilt from its records, the calls go on under what was read before, and the session is told so. A change of the scope stops no job and no pane that already runs.

*In the code:* `mcp/worker.py` (`WorkerContext`, `_changed`), `exec/scope.py` (`ScopeCheck._rules`), `engagement/settings.py` (`LIVE`).

## Held targets

The scope can be given an order. An entry may carry `after`, a list of other `scope.in` values that must be finished first, and a target may carry `code`, the `repo` entry that holds its source. A mistake in either, such as a cycle or a value that is in no entry, is a fault of the file: no run and no worker session starts on it. Brief intake fills both when the brief says so.

An entry with `after` is held until every row of the values it names is finished and none of their findings has its own review pending or sent back. A value with no row yet counts as open. While an entry is held, the coordinator starts nothing on it.

A held target is also kept from the sessions that could reach it from another row. These are the sessions on the row of a range, a wildcard or a list, for every held target, and those on the repository a held target's `code` names. They are refused any destination that covers it: its name or address, a name or address that its name resolves to, or a range that holds it. A name under it is covered only when the entry is a domain. The refusal says what the target waits for and opens no gate. While the pod does not answer what a held target resolves to, such a session is refused every address.

A file that a worker writes may name a held target; the line that runs the file is refused.

`first: true` marks an entry that the client named first. It moves the host to the top of the list of hosts, and holds back and admits nothing. The operator sets it, or brief intake where the brief says so; no worker writes it, nor the planner's session.

The `code` link serves the target once it is open: its handler reads the audit's accepted findings and tries them live. A live draft with the root cause or the fix site of one of them is filed as an instance of that finding.

*In the code:* `engagement/scope_order.py` (`open_predecessors`, `held_behind`), `engagement/models.py` (`order_problems`), `exec/scope.py` (`ScopeCheck.held`), `state/tracks.py` (`code_of`), `coordinator/endpoints.py`.

## Admission and promotion

A target is a row of the coverage, worked on its own. Which hosts become targets is the engagement's `admission`, `map` or `inventory`. The engagement file decides, else the kind of work's. Where neither names one, it is `inventory` when `scope.in` holds a wildcard written `*.x` or a network of more than one address, and `map` otherwise. Only an engagement that works hosts can take `inventory`, and none in `ctf` mode. The default is computed again whenever the scope changes, so adding a range can switch it.

The coordinator seeds the coverage from `scope.in` on a first run. An `asn` or `ad_domain` entry and one made only of special addresses, which name the pod itself or its link, get no row.

**Under `map`** each entry is a row. A range is swept and scouted, and no handler works it. Each host the map holds inside it becomes a row, whenever it was recorded, up to 256, and the operator is asked about the rest. A range the operator set aside makes no row until he reopens it. A `*.x` wildcard is scouted and then split once, by the same bound. A name goes to the row that owns its address, as a virtual host of that row. An address in scope that no row owns opens a `new-host` gate, and in `ctf` a private one becomes a target at once.

**Under `inventory`** a host becomes a target only when it is promoted. A range, a domain and a repository have a row each, and the hosts the entries name one by one share the row `+hosts`. These rows are never split and no handler works them. Their scouts and the harness's pipelines record the hosts found in the inventory, a list kept apart from the coverage ([`ledger.md`](ledger.md#the-inventory)). A row closes when its pipelines are over and no host is left to read.

A change of the setting undoes nothing: a row that exists stays. A switch to `inventory` sets aside the lead rows a range already had. A switch back to `map` splits a `+hosts` row that no handler worked.

A **promotion** makes a host in scope a target. It comes from `magi scope promote`, from `magi inventory promote`, from the `target` option of a `new-host` gate, or from an approved `promote` gate, by which the planner asks for hosts of the list. It refuses a name a row goes by already, a special address, a login-only host and a host out of scope, and one promotion takes at most 30. It widens no scope: a host that no entry covers first passes a `new-host` gate when it is the client's, or a `scope` gate.

`roe.depth` says how far the run goes. Under `recon` no promotion is taken, no handler starts, and a worker's typed command only looks at a target ([`worker-tools.md`](worker-tools.md)). It stands only under `inventory`. Unset, the kind of work decides it, `recon` for an external surface on a client's or a program's target and `testing` otherwise.

A target declared later, by an edit of the file or by a `scope` command, is seeded at the next pass, or joins `+hosts` under `inventory`. A range that the operator approves at a `new-host` gate is seeded with his approval under `map`, and worked like one the file names. An entry whose name a row already owns makes no second row under `map`.

An Active Directory domain is recognised from its machines, wherever hosts are what the work covers. Once a host in scope states its domain, the domain enters the ledger's directory, unless the scope excludes it. That contacts nothing and adds no scope entry. The row of its domain controller then gets the method for such domains.

The coordinator asks of a host its class, the first of these that fits: `excluded`, `login-only`, `in`, `tooling`, `unknown`. Only `in` is of the scope. A tooling host is one that commands may reach beside it, such as a package mirror, and is never a target.

*In the code:* `engagement/profile.py` (`WorkProfile`), `coordinator/targets.py` (`place_mapped`, `decompose`, `promotion_refusal`, `promote_approved`, `place_new_host`), `coordinator/seeding.py` (`read_parts`), `state/inventory.py`, `state/rows.py` (`HOSTS`, `container`), `exec/scope.py` (`ScopeCheck.classify`).

## What a pipeline contacts

A pipeline is a fixed series of tools that the harness renders and runs as one job. The scope holds it by its input and its flags.

The harness writes the input file, and each host in it passes the verdict that a worker's command would get. A refused host is left out, with no gate, and so is a held one. A closed host is left out of every input but that of a pipeline which only looks names up. One item is one line, and an item with a control character in it is dropped, so no text of a recorded fact can add a line that nobody judged. Names that a tool derives on its way, the guesses of a name search or a list of virtual hosts, are filtered against the exclusions and not judged one by one.

Some pipelines ask third parties and not the client: web archives, certificate and tenant look-ups, code search. The answers that lie outside the seed or in `scope.out` are dropped. A source that needs a key is asked by the harness itself, and only once the operator asked for it: a search engine by its key in magi-core's environment, GitHub by an organization of the client he lists. `roe.scan.never` keeps any pipeline from starting, whoever asks; a client's lists the search engine until the operator takes it off. The operator chooses the search service, and one run sends it 200 queries at most.

A third party is told what it is asked about, so the names of a client's inside network go to none ([ADR-0068](../adr/0068-whose-the-scopes-names-are-is-said-and-never-looked-up.md)). The engagement says whether its names are public or internal, by `scope.names`; unset, they are internal where `scope.in` holds a private network or address. A name under a lab suffix such as `.local` is internal in any case. Nothing is looked up to decide it. The file of each pipeline states whom it contacts: the target, a third party, or resolvers alone. One that asks a third party is refused on a row whose names are all internal, whoever starts it, and is given the public names of a mixed list. Every other pipeline looks internal names up at the pod's own resolver. A tool that would ask public resolvers by itself has the pod's in [its settings](pods.md#the-browsers-name), and a run on public names names the public ones by an option.

Behind a gateway that carries a VPN the pod's own resolver is the gateway, and so is any public one a command names. The gateway goes by the domains known to be the client's inside, which it is told with the rest of [its rules](#the-gateways-rules), and not by the default of `scope.names`: a listed name under none of them is asked at the public resolvers first ([`pods.md`](pods.md#behind-a-gateway)).

What a list of internal names and private addresses gets is the inside's scans, as a private network does: its names are resolved first, and the port scan takes their addresses from the inventory, those that a scope entry covers. An internal wildcard has no such scans, which read a network; it keeps the scans that are built from a domain and ask nobody outside.

A port scan of a range leaves out the addresses of the exclusions and of the held targets, and those their names resolve to in the pod. While the pod does not answer for one of these names, the scan does not start.

The flags bound what a page can add. The web tools follow a redirect or a link only on the host they were given, or not at all, but for the browser told of below. A host that refused an earlier look is asked no more pages of a list. Two limits remain: a host is contacted at whatever its name resolves to at that moment, and in the detection and takeover scans a template that names another host in its own requests is not held back.

What the listing of a web port's inputs sends only reads, but for one fixed `POST` that asks a GraphQL endpoint for its schema where `GET` gives none. A WebSocket address that a script holds is asked for its handshake alone, and only on an origin of the run. What the probe may send is for `roe.scan.probe` to say ([`../engagement-files.md`](../engagement-files.md#what-the-harnesss-own-runs-send)); no run uploads a file or sends a message to a socket ([ADR-0064](../adr/0064-a-line-says-where-a-value-stands-and-what-no-run-sends.md)).

Where the crawl kept a script, the listing also runs the port's pages in the pod's Chromium and presses what they show. The browser has one way out, a proxy inside the program that drives it, so one rule holds for all that a page, a frame or a worker thread asks: `GET`, `HEAD` and the `OPTIONS` a browser asks before a read go out, one by one at the run's rate, and any other request is listed and answered on the spot. A page may ask another host. The harness writes what the scope admits as the run starts into a file beside the program: the declared entries and the operator's allow rules, less what is excluded, login-only or held back, and less the pod's own addresses. A read goes to such a host, a redirect's next step included, at the one address its name had when the crawl first asked for it; any other host is named and not asked. The session of an account goes to the origin whose pages are loaded and to no other. The program also keeps the forbidden paths and the end of the testing window, with a gateway and without one ([ADR-0067](../adr/0067-what-a-page-asks-leaves-by-a-door-of-the-harness.md)).

A pipeline that runs as an account presents the session file a handler recorded for it. The harness passes the file's path and never reads it, and the start passes the account and credential guards first. The probe as an account asks nothing that only another account was shown, and no such pipeline asks a path that signs the account out.

The comparison of accounts presents several such sessions, and its start passes the guards for all of them at once. An account that is denied, that did not log in or whose session is retired is left out, and the table names it. It sends `GET` alone, and only requests that a listing holds. The replies may hold a client's records, and no file ever holds one ([ADR-0063](../adr/0063-accounts-are-compared-by-the-harness-on-what-their-own-pages-list.md)).

*In the code:* `exec/pipelines.py` (`run_input`, `_admitted`, `_refused`, `Pipeline`, `never_runs`, `fits`, `outside_refusal`, `resolvers`, `comparison_file`, `_reach`), `exec/scope.py` (`ScopeCheck.followed`, `ScopeCheck.internal`), `mcp/tools_pipelines.py` (`pipeline_start`), `coordinator/driver.py`, `content/pipelines/`.

## The argument check

### One reading of a line

The extraction package reads the destinations of a call, and its package docstring lists every shape a destination can take. One walk reads a line once. It cuts the text into bash's words, finds the commands with their arguments and redirections, and follows the texts those commands hand to another reader: a `-c` string, an inline program, a remote command, a here-document, a command substituted in a word or in an unquoted here-document. Every check of the line asks the product of that walk and cuts no text of its own: the scope check, and the guards on deletes, noise, brute force, accounts and run files ([ADR-0028](../adr/0028-the-scope-reader-walks-a-line-once-and-a-rule-applies-to-a-position.md)).

What a word means follows from its position: the command it belongs to, the argument or option it stands in, and the language of the text around it. What a tool's positions hold is data, one YAML row per tool in `extract/specs/` ([ADR-0050](../adr/0050-a-tools-fact-is-a-row-and-every-check-asks-the-one-reading-of-a-line.md)). An option is read in its joined or clustered form only when the row lists it. Where a host stands inside a longer word, as in `host=db01 user=x` or `sql01\INST`, a pattern in the row finds it. A subcommand is read by its own options and operands. A command with no row is read by the shape of its words.

A form of ordinary work that the check misses is closed by a row, or by an example line in one, so that every check sees the same word. A trick played against the check is a known limit, stated in [`../security.md`](../security.md#what-is-not-promised).

### What a command does at a target

The same walk tells what a line does where it acts, apart from what it contacts. Each command keeps the machine it runs on and the command that took it there. `ssh h reboot > a` restarts `h` and writes `a` in the pod, and in `ssh h "$(cat f)"` the `cat` runs in the pod, since bash expands the word before `ssh` is given it. A tool that runs in the pod acts at a target where it takes a host and the line has it reach one, as `curl -X DELETE` does, or where its row says that it works on another machine by its own configuration, as `kubectl` does. What a client hands to a server by a local socket (`psql -h /tmp/pg`, `mysql -S my.sock`) is done on the machine the client runs on. A loopback address or no host does not prove that, since a tunnel or a variable can lead elsewhere.

What a tool does is for its row to say: it destroys a store or a tree whole, stops a machine or a service, floods, deletes, or changes an object. The word that decides is the one at the command's own place, so `gcloud compute instances describe stop` stops nothing. Where the tool acts on an account, the row marks the word that names it, as in `usermod -L bob`. A statement that a database client sends is read by the rows of its language, found by the word it opens with after any comments. A file that a shell of the target writes by a redirection is a change by itself. In a line that is typed, and in a string of a program, a word that no row names is taken for no command, nor is a web address, since another reader than a shell may take it: a `>` behind one tells nothing, as it may compare. Of a web request only the method and the form tell a change (`PUT`, `PATCH`, `DELETE`, an upload). A `POST` with a body tells none, since nothing in it sets a change apart from a login or a search.

In a program's source a string is read where it spells a whole command line, or where it opens, in upper case, with a statement that destroys or stops. What the program's libraries do at a target is not seen, nor is a command that is built as the line runs or that a pipe brings. The [act guard](worker-tools.md#the-act-guard) asks for this reading; the delete guard has one of its own.

### Contact, mention, text set aside

A destination is a **contact** where a program may connect to it: a tool's host argument, a URL that begins a word, `/dev/tcp`, a variable or a file that feeds one of these. It is decided against the whole scope. A tool that reaches a fixed host when the line names none, as `aws s3 ls` does, has that host as a contact ([ADR-0057](../adr/0057-a-command-that-names-no-destination-is-given-the-one-its-tool-reaches.md)).

It is a **mention** where it is only text: in a request's body, in the path or query of a URL, in the name of an output file. A request says things to the host it goes to, and none of them is where the pod connects: a target may be asked to fetch the metadata service, or to answer under another name in the `Host` header. Where a request file is given to a tool, its `Host:` line is a contact, since it tells the tool where to connect. An undeclared or link-local mention earns a note and opens no gate. A mention of an excluded or held destination, or of a name the pod did not resolve, is refused all the same. A name that only follows a slash, as a step of a path on another host (`http://shop.example/partners/db.example`, `?next=/partners/db.example`), is not read as a destination at all.

The same holds however the request is spelled on the line. What a variable or a `for` list holds is a mention where the line uses the variable and every use is in the place of a mention. One use that may reach a contact makes it a contact, and so does a doubt: a use in a command that no row describes, in a text a shell evaluates, in a file the line uses again, by a program the variable is exported to. An array's elements are contacts. So is what a line typed into a session or a script sets, since the next line, or whoever sources the script, can use the variable.

curl's `--resolve` and `--connect-to` give a connection another address. For a URL whose host and port an entry fits, the contact is that address and the name is a mention. An entry that fits no URL of the line changes nothing, and none counts beside a proxy, a configuration file or `--next`.

What a printer, a here-document or a here-string gives a tool that sends bytes to the host it names, as `nc`, `socat`, `telnet` and `openssl s_client` do, is a mention. It is a contact where the text holds a command line, which a shell at the far end would run, or a substitution, and where it goes to a tool whose host runs what it is sent, as `ssh` does. A file given to `nc` is read as a list of targets is.

Text that no program reads is **set aside**: a comment, or what `echo` or `grep` prints when nothing takes the output. It refuses nothing.

The tiers hold on a command line, in a script, in a program's source and on a typed line. In a program's source a URL or an address in a string is a contact, for no value is followed to where it goes, but past the host of a request's address (`http://target/fetch?url=http://…`) and as the value of a `Host`, `Origin`, `Referer` or `X-` header (`"Host": "…"`) it is a mention. A line typed on the display, a pane line read back at its Enter and the content of a file have contacts alone ([ADR-0040](../adr/0040-a-destination-on-a-shell-line-is-a-contact-or-a-mention-by-where-it-stands.md)).

### What is read as a destination

In a host position any shape counts, a single label included. The place of a URL is one for a word with no scheme where the tool itself puts a scheme before it (`curl dc01`), and not where the word may be a file's or an image's name (`git clone src`), nor in a program's source, where the words beside a tool's name are seldom its arguments. Elsewhere a dotted name counts when its last label is a country code, a common or lab top-level domain, or one that `scope.in` uses, and is not a file extension. An address in full counts nearly anywhere, except as a product version. A reserved name such as `.example` is no destination, nor is a reverse name such as `10.in-addr.arpa`, which only a resolver is asked for, nor the authority of a URL such as `s3://`. In a program's source identifiers name nothing, while quoted names, addresses and URLs are read.

A shell variable in a host position stands for the values the line gave it, and an array for all its elements. A variable whose value the check cannot trace names no destination.

### Files

A script or configuration that a line runs or feeds to a tool is read from the pod and checked too, whole up to 512 KiB; a larger one is refused. A file whose kind is not certain (a word list, a source to compile, a list of hosts in the place of a host) is checked by its first 512 KiB, and compiled code is not read. The part of a file that only describes it is left out where the tool's row names it: the `info` of a nuclei template holds its title, its author and its references, and nuclei sends nothing of them. A file in which that part cannot be told apart for certain, since a key stands twice or a value in it is used elsewhere, is read whole. What a fuzzer's word list is, the place of its keyword says: targets where it stands in the host of the address asked, text for the target where it stands past that host, in a header or in a body, and such a list is not read. A list whose keyword the line does not place is read as targets, unless the tool puts its words nowhere but in a request. A run file the pod lacks is refused, since nobody can say what will run, unless the line itself writes it whole. A program of the pod's image is not read unless it was changed.

The check follows `cd` through a line, in every combination of changes that could fail, and refuses a line whose directory it cannot tell. A path the line writes that is not spelled out is refused when it may be a resolver's or a tool's configuration, such as `~/.curlrc` or a file in `/etc`.

Some indirect forms are neither read nor refused: a run file named by a variable (`bash $F`) or by a pattern.

### Which calls are checked

- The line of an `exec` or a `job_start`, before it runs.
- The text of `session_send`, `gui_type` and `gui_key`, as the line it completes.
- The scripts and tool configurations that `write_file` and `edit_file` leave, and the pod files a line uses.
- The host that a structured call names, or the address a `request` gives to connect to in its place: `request`, `lookup`, `run_check`, `gui_rdp`, `gui_vnc`, a gate request for an endpoint, `advisory_fetch` and `poc_fetch`. The last two also take only an `https` URL on an advisory host and follow no redirect.

Before any of this, a tool that would reach a target asks the rules of engagement. Outside the testing window it is refused, also in an OSINT session, which has no scope check. Reading and writing files, waiting on jobs, stopping them and taking a screenshot stay open. The question is asked by each tool, so a new tool that reaches a target must ask it itself (`check_roe`).

*In the code:* `exec/extract/` (`walk.py`, `shell.py`, `arguments.py`, `files.py`, `readings.py`, `acts.py`, `specs/`, `tables.py`), `yamlio.py` (`undescribed`), `exec/scope.py` (`ScopeCheck.decide`), `mcp/calltext.py` (`CallText.acts`), `mcp/linecheck.py` (`check_exec_line`, `check_content`), `mcp/panes.py`, `mcp/worker.py` (`check_roe`), `state/holds.py` (`closed`).

## Session lines

A session is a persistent terminal in the pod. A line typed into it with `session_send` is checked before the key that runs it is sent, and is known in one of two ways ([ADR-0005](../adr/0005-session-lines-are-tracked-then-read-back.md)).

While only plain characters and simple editing keys are sent, the harness **tracks** the line and checks it whole before any key reaches the shell. It also keeps the variables and the remote client that earlier lines set, for the checks of later ones.

Any other key makes the line unknown, as does a character that may start a history expansion, and a pane the coordinator did not open in this run starts that way. An unknown line is **read back**: the keys are typed without the one that may run the line, the pane is read, and the line it shows is checked. When the pane cannot be read or may show only a part, the Enter is refused, and so is a line that still holds a history expansion.

A Ctrl-C, Ctrl-Z or Ctrl-\ after an Enter in the same send is refused before any key goes out, because the terminal would drop lines the check has already read. The calls on one pane run one at a time, in the order they arrived. Sessions need tmux 3.0 or newer in the pod.

The display is checked as one focused field, put together from `gui_type`, `gui_key`, `gui_click` and lines that drive it with `xdotool` or its like. A click, a caret key or a paste leaves the field unknown, and its Return is refused until the field is cleared with Ctrl+A and Ctrl+C and typed again. The `gui_*` tools hold a lock in the pod while they send keys; an `xdotool` line does not, so the two can interleave.

*In the code:* `mcp/panes.py` (`in_order`, `_assemble`, `_read_lines`), `exec/gui.py`, `exec/service.py` (`_require_tmux`).

## Decision order

Each contact of a call is decided in this order, and the first step that applies settles it.

1. **Implicit.** `localhost` and a single special address that is not link-local pass. A special address names the pod itself, every host of a link, or no host.
2. **Excluded.** A `scope.out` entry or a deny rule refuses it, whatever `scope.in` says. A range that holds an excluded address is refused, with the advice to split it. A name in scope that the pod resolves to an excluded address is refused as well, and so is a tool told to pick random targets.
3. **Held.** On the row of a repository, a range or a list, a destination that covers a target the scope order holds back is refused ([Held targets](#held-targets)).
4. **In scope.** The destination is reached when it is one of these:
   - what a `scope.in` entry covers, or an operator's rule allows;
   - an address or canonical name that a name in scope resolves to in the pod, unless it is private or special;
   - a login-only host, a tooling host, or the pod's own address;
   - a name the run made for the pod, in full or by its first label alone: a fixture still owed was registered with the name and an address the pod bears now, and the pod resolves the name to nothing else ([`worker-tools.md`](worker-tools.md#fixtures-and-removals)). The label of a name that an exclusion covers, or that another host of the scope, the rules, the map or the inventory bears, is no such name;
   - for a cve session, a host of `pods.advisory_hosts`.

   Tooling hosts come from `pod.extra_allow`, `pods.incidental_hosts` and the target owner's egress extras. A name the pod does not resolve is refused as unread where an exclusion or a held target could hide behind it.
5. **Of nobody.** An address of the ranges kept for examples in documentation (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`, `3fff::/20`) passes unsaid: published code and templates are full of them, and no network routes one. As soon as an entry of the scope, an operator's rule, the map or the inventory holds the address, or an address of the range named, it is decided like any other. The names `example.com`, `example.net` and `example.org` have hosts and are no such case.
6. **Undeclared.** The unknown-host policy decides the rest: `scope.unknown_hosts`, else `add` in `ctf` and the target owner's policy in any other mode.

| Policy | An undeclared destination | Default for |
|---|---|---|
| `refuse` | is refused, with how to ask for it | a lab outside `ctf`, the operator's own targets |
| `gate` | is refused, and a `scope` gate is opened for the first one the call names; a session whose role opens no gate is refused without one and told to name the host in its hand-back | a client's and a program's targets |
| `allow` | is reached | nobody |
| `add` | is reached and joins the scope when the mode takes it in by itself ([Self-scoping](gates.md#self-scoping)), else is refused | `ctf` mode |

Three rules stand above the policy. A cve session is refused every undeclared destination. A vendor's advisory host is refused to every other role. A link-local address is contacted only when an entry or a rule names it, and no gate policy can approve one.

Under `add` the coordinator writes the allow rule at its next pass. A host whose rule the operator removed is not taken in again. One call may reach at most 25 undeclared destinations.

A decided `scope` gate becomes a rule and an entry of `engagement.yaml`. A denial by the gate policy, in a run where nobody answers, is the exception that matters: it answers that step alone and records nothing.

A line that contacts any destination takes one token of the rate limit, `roe.rate_limit_rps`, and is refused with the wait it would need when none is left.

An OSINT engagement has no scope check, so nothing detects that a line contacts its subject. Its gates and guards stand in for the check only where a session asks or a guard reads the line.

*In the code:* `addresses.py` (`documentation`), `exec/scope.py` (`TABLE`, `ScopeCheck.rows`, `ScopeCheck.decide`, `ScopeCheck.nobodys`, `ScopeCheck._is_pod`, `ScopeCheck.from_engagement`, `resolved`), `mcp/worker.py` (`_enforce`), `exec/takein.py`, `state/modes.py`, `state/reactions.py`, `engagement/loader.py` (`record_scope_rule`), `exec/ratebucket.py`.

## The gateway's rules

An engagement that sets `pod.gateway` has its scope written out as sets, for a gateway container that stands between the pod and the network and holds no ledger. The file is `gateway/in/rules.json` in the engagement directory. Under `record` the gateway lists what they would refuse, under `enforce` it refuses it, and the argument check decides as it does without one. With a VPN it refuses in either mode what no tunnel leads to at a private address, whatever the scope says of it ([`pods.md`](pods.md#behind-a-gateway)).

The sets come from the scope check, which reads them from the same indexes its decision does. They speak for the pod and not for a session, so they are the union of what the sessions may reach: a target the scope order holds back from one row is among them, and so are the advisory hosts of a cve session. What a name in scope resolves to is not in them, since the pod's names are resolved through the gateway.

The exclusions and the deny rules stand above everything else. Open whole, on every port, are the addresses, networks and names of `scope.in` and of the allow rules, the addresses and networks of the tooling hosts, less the link-local part of a tooling network, and in `ctf` what a call named that no rule has ruled on yet. Open on the web's ports alone are the names of the tooling, login-only and advisory hosts, the hosts a pipeline's `reaches` names, and each name in scope that is shared. Beside them stands what else the gateway goes by: the forbidden paths, the HTTPS it reads inside and the names it leaves closed, the callback ports the ledger has booked, the published ports and the VPN's files.

With a VPN the file also says who is asked for a name: the public resolvers, the domains whose names the client's own server alone is asked for, and those for which it is asked first. The known domains are those of the directory records, those a host's `domain` fact names and the `ad_domain` entries, read by the function that also ties a host to its domain. A `scope.names` set to `internal` adds the names and wildcards of `scope.in`. A domain found in the run is in the gateway's file within seconds.

A name written `*.x` stands for `x` and every name under it, and of two entries the narrower one holds. So a name in scope that is shared has an entry of its own beside the wildcard that covers it, while a tooling name the scope covers has none.

A host is **shared** when its latest `httpx` fact names a CDN or a web application firewall, and the addresses the scans found for it are shared with it. A `cloud` part marks nothing: a machine at a cloud is its customer's own and is open whole like any other. A host with no such fact yet is not shared.

A kind of work with no scope check, OSINT, opens its tooling and the pipelines' third parties alone, and nothing of `scope.in`.

magi-core writes the file, by `magi gateway keep`, the one process its container runs of itself. Each second it compares the position of the ledger and the dates of `engagement.yaml`, `harness.yaml`, the owners' files and the pipelines with those it last read, and computes the rules again when one moved. The scope and the live settings are the ones the ledger recorded, as for a session's call, so the file never bears a position whose scope it lacks. It is replaced whole when the rules changed or it is 20 seconds old: an older one says that magi-core is gone, and under `enforce` a gateway whose file is a minute old lets no new connection out. An engagement that does not load keeps its last file, which then ages, and magi-core's log says why once.

The gateway answers in `gateway/out/`: its state, with the position it applied, the names it resolved, its contacts and the web requests it read.

### What a refusal leaves

A gateway that enforces refuses a new connection its rules do not open, and on the web ports a session or a request for its name or its path. It notes the first within a second, as often as they come, with the names the pod had asked for at that address, whether the rules admit them or not; the others have a line of their own at once. MAGI reads both as one list and refuses nothing by it.

In a pod held to its gateway no command, no job, no pipeline and no line of a session runs unless the inner network is the pod's only one, as an inspect at most 30 seconds old shows. The result of a job ends with what was refused while it ran: `refused by the gateway, not by the target: 192.0.2.9:443 (not in scope)`, with the names if there are any. An install into the pod that fails says the same, and so does a job under `record` where the engagement sets a VPN, for a private address the tunnel does not lead to (`no way but the VPN`). When the gateway stopped, started again or fell silent in that time, its record cannot answer for it, and the line says so: what did not answer then says nothing of the target. One that stood still for less than a minute and went on is not noticed. The gateway sees the pod and not the process, so a refusal that another session's command met in that time is in the line as well.

When a pipeline's job ends, its run is recorded with the hosts the gateway refused in the meantime, as `unreached`. Only what a rule could admit counts: a host that is not in scope, a name that is not admitted, another port of a shared address. With them counts a private address that no tunnel led to. An excluded host, a forbidden path or a web client's try over UDP is no such thing. Whoever in the pod asked for a host, two runs that overlap both carry it. A run with such hosts is cut, and settles all the same: what follows it starts, on what it found. The hosts stay on its record, are told in the call's result, and stand under "Not tested". Once the gateway opens every one of them, the harness starts it again within seconds, unless that run is the second in a row to be cut; what followed the first run is not repeated. A host outside the scope is open once a rule admits it, and a private address behind a VPN only while the VPN is up as well. Where the gateway closed while the run went, since its rules were too old, or was down or silent for a part of it, the run keeps no exit code, settles nothing and is tried again like a failed one. A target that begins to refuse the run is another thing, and only that closes hosts.

Under the unknown-host policy `gate`, each pass also reads the refusals since the last one and asks the operator about those that concern the client. A name under a domain that `scope.in` names, and that no entry covers, opens a `scope` gate on the run. So does an address that a name in scope shares with others, when it was refused on a port that is not the web's. Each destination is asked about once, whatever the answer was. Every other refusal stays in the record.

*In the code:* `exec/gateway.py` (`rules`, `destinations`, `asked`, `Keeper`, `state`, `wait_applied`, `during`, `refusals`, `behind`), `state/directory.py` (`known_domains`), `exec/service.py` (`ExecService`), `coordinator/installs.py` (`run_install`), `mcp/recording.py` (`ran`), `state/pipeline_runs.py` (`Run.cut`), `coordinator/driver.py` (`_admitted`), `state/reactions.py` (`refusals`), `coordinator/loop.py` (`ask_refused`), `exec/scope.py` (`ScopeCheck.opened`), `state/scanned.py` (`shared`), `exec/pipelines.py` (`Pipeline.reaches`), `commands/ops.py` (`gateway keep`).

*Read next:* [`gates.md`](gates.md), [`pods.md`](pods.md), [`roles.md`](roles.md), [`run.md`](run.md), [`tooling.md`](tooling.md).
