# Engagement files

An engagement lives in two places on the operator's host. Its **pod**, an Exegol container, is where the commands of its
workers run; one that opens or runs what was taken from a target, under `/workspace/taken`, runs in a second container
without a network. Its directory holds the operator's inputs, the results and the **ledger**, the record of every change
a run makes.

Most of what follows is a setting of `engagement.yaml`. A setting is changed with `magi set <key> <value>`, on the
Settings page of the web, or in the file itself. Commands that act on an engagement take `--eng <owner>/<slug>`, which
the examples leave out. A new file holds what `magi new` was given and, on a client's or a program's target, the
[gateway](#pods-vpn-and-tools), under a comment that names every setting with what it takes and its default. A key MAGI
does not read, a misspelt one or one of an earlier version, keeps the file from loading, and the refusal names the line
to delete; `harness.yaml` is read the same way.

![Where a setting comes from: engagement.yaml over the owner's and the work's files, over harness.yaml, over the built-in defaults](images/settings.svg)

## Pods, VPN and tools

A pod is created on the host by **Pod up** on the web, `magi pod up`, or `magi new --up`. Its network, image, VPN and
desktop are fixed at that moment, except that a gateway takes up another VPN file by itself. To change one of them later,
remove the pod with `magi pod remove` and create it again; the removal deletes the pod's private workspace. The pod's memory
limit can be changed on a pod that stands.

`pod.network`, or `--network` on `magi new`, picks the pod's network:

| Network | What the pod gets |
|---|---|
| `docker` (default) | Docker's default bridge, which every Exegol edition offers |
| `nat` | the wrapper's own NAT bridge for the container; Exegol Pro only |
| `host` | the host's own network stack, for work on the host's segment |

The network enforces the scope only behind a gateway that is set to `enforce`. On every network MAGI checks the
destinations a worker's command names; OSINT, which contacts no target, has no such check. A cloud CLI that names no host
counts as reaching its provider, so `aws` is checked as `amazonaws.com`.

**Gateway.** `pod.gateway` asks for a gateway, a container of its own that the pod's traffic leaves by. `magi pod up`
makes it with the pod, and the VPN and the published ports are then the gateway's. Start such a pod with `magi pod up` or
in the web: started with `exegol start` it has no route, and its state reads `no route`.

| `pod.gateway` | What it does |
|---|---|
| `enforce` | refuses what the scope would refuse |
| `record` | notes that and refuses nothing, but for a private address your VPN does not lead to (see **VPN** below) |
| `off` | no gateway, on purpose |

`magi new` and the create page write `enforce` where the owner is a client or a program and the kind of work contacts a
remote target. No gateway can stand before a pod on `network: host`, and a code audit or OSINT contacts no remote target: such
an engagement gets none, and the answer says why. A lab's and your own get none either. The key `gateway` of the owner's file
under `content/owners/` holds that default. Change the setting before the first **Pod up** if you want another one.

An engagement whose file does not name the setting has no gateway. On a client's or a program's remote target each run
start then says so in one line, until you set one up or set `off`.

To see what a run needs before anything is refused, set `record`, read `magi gateway report` after it, and set `enforce` once
every host the work needs is in the scope, in `pod.extra_allow` or in a list. A pod that has a gateway follows a change
between the two within seconds, and sessions that start from then on hold to it; a pod made without one has to be removed
and created again, and so has one whose setting becomes `off`.

A host refused under `enforce` fails for the command as a closed port does, and the command's result ends with `refused by
the gateway, not by the target` and the host. `pod.extra_allow` admits one within two seconds. If magi-core is down for a
minute, the gateway lets nothing new out until it is back.

The outside sources that MAGI's own scans ask are open from the start, on the web's ports: the web archives, Microsoft's
sign-in service, GitHub, the maker of nuclei, and those that subfinder asks without a key. One that you put in `scope.out` is refused. Two
kinds are open only once you name them in `pod.extra_allow`: the sources you gave subfinder a key for, and the providers
at which `roe.scan.verify_leaks` tries a secret. The tools MAGI puts into [My-Resources](provisioning.md) are downloaded
outside the pod, so no host has to be admitted for them.

Behind a gateway there is no IPv6. A run on a scope that lists an IPv6 address or network says so and asks you before it
starts.

MAGI keeps the engagement's scope written out for the gateway, in `gateway/in/rules.json`, about two seconds behind any
change. magi-core does it with `magi gateway keep`, which it starts by itself and which goes on until it is stopped; you
need not type it. The setting does not go with `pod.network: host`, and a file that holds both is refused. Three more
settings say what the gateway looks at:

| Setting | What it says |
|---|---|
| `roe.forbidden_paths` | pages no request may ask for, each a host and a pattern of its path, such as `shop.example.com/checkout/*`; `*` is the only wildcard, and the host is one name or address |
| `pod.gateway_tls` | the HTTPS the gateway reads inside: `paths` (default), that of the hosts `roe.forbidden_paths` names, or `all` |
| `pod.gateway_unopened` | names, or `*.domain`, whose HTTPS the gateway never reads inside, whatever `pod.gateway_tls` says |

With `pod.gateway_tls: all` the gateway also keeps what it reads: each request and its answer, whole, sign-ins, cookies and
the personal data of an answer among them. They are files of your user under `gateway/out/web/`, 5 GB at most, the oldest
leaving first, and they stay until you archive the engagement with `--purge-evidence`. On a client's engagement that setting
is the one step to take, so decide it with the client's rules in mind.

A host that asks its visitors for a certificate (mTLS) answers only through a connection the gateway leaves closed, since
the certificate's key is in the pod: name it in `pod.gateway_unopened`. The gateway then records its name, address, times
and sizes, and nothing of what was said. A host cannot be on that list and in `roe.forbidden_paths` at once: nothing would
hold the paths, and the file is refused.

The gateway is what holds the forbidden paths, so an engagement that names one needs `pod.gateway: enforce`. Set the
gateway first and the paths after it, or both at once: a change that would leave the paths without it is refused,
whichever of the two settings it touches. An engagement whose file already holds paths alone still opens. Its settings
page shows the problem, `magi run` and `magi pod up` refuse with the same sentence, and either way out mends it:
`magi set pod.gateway enforce`, or `magi reset roe.forbidden_paths`. A pod made without a gateway has to be removed for
the first, and its private workspace goes with it, drafts and evidence included; the second keeps the pod. A pod on
`network: host` can have no gateway, so an engagement on it names no forbidden path: leave the host out of the scope
instead. No check of a command reads the paths, so say what must not be requested in `roe.prohibited` as well.

**VPN.** Upload an OpenVPN `.ovpn` or a WireGuard `.conf` under Settings › Pod & VPN, or store it with
`magi pod vpn <file> [--auth <file>]`. The OpenVPN auth file holds the username on its first line and the password on
its second. The command copies both into `vpn/` and names them as `pod.vpn` and `pod.vpn_auth`. The VPN runs inside the
pod, or in its gateway where there is one. A pod keeps the VPN it was created with. A gateway changes over to another file
within seconds, and to one stored under the same name once its tunnel ends.

Behind a gateway, a VPN is the only way to a private address (10.x, 172.16.x to 172.31.x, 192.168.x, 100.64.x to 100.127.x).
While it is down, or where it does not lead, the gateway refuses the connection, under `record` too, so that no machine of
your own network is tested in place of the client's. The command's result then says `no way but the VPN`, as does
`magi gateway report`. The price: with a VPN set, a run reaches no target on your own local network. Put such a target in an
engagement without a VPN. Public targets are reached as before.

**Desktop.** `pod.desktop`, or `--desktop` on `magi new`, gives the pod Exegol's desktop, which the web's Desktop link
opens in the browser. A screen helper then works on that screen, so the operator can watch it and take over. Without it
a screen helper works on a screen nobody sees. The link opens on the machine the pod runs on, with a gateway or without.
Behind a gateway a pod has it from its creation on: where the web says that a pod has no link to a desktop, remove the pod
and create it again with `pod.desktop` set.

**Shell.** The Terminal on the web and `magi pod shell` open a shell in the pod.

**Image.** `MAGI_EXEGOL_IMAGE` in `.env` names the Exegol image of new pods: `free` when unset. Run `./start.sh --build`
after a change, which also restarts the host agent that creates pods for the web. `pod.image` sets the image of one
engagement.

**Memory.** Nothing limits what a pod takes of the host's memory unless `pod.memory` is set. It takes a size as Docker writes
one, such as `16g` or `512m`, which is also the least. All processes of the pod take that much together at most, and none of it
goes to the host's swap. Past it the kernel ends the process that holds most, in practice the command that grew, and the pod,
the run and the host go on. The result of such a command shows exit 137, which any killed process gives. The gateway and the
[second container](operating.md#the-checks-at-a-run-start) are not under the limit.

A change, and a reset that lifts the limit, is taken up at the next **Pod up**, which a running pod takes too and a live run
goes on through. The web's Pod card and `magi pod status` show the limit in force and the one that waits. A limit below what
the pod holds at that moment ends processes at once.

**Ports and the wrapper's other options.** These too are read when the pod is created; behind a gateway, `pod.ports` is
read at each `magi pod up`. A value that would open the host to the pod is refused:

| Setting | What it takes |
|---|---|
| `pod.ports` | the ports the pod publishes on the host, for callbacks: `8443`, `8000-8010`, `8443:443` or `5353:53:udp`, without an address of the host |
| `pod.caps` | what the container may do beyond a plain one: `NET_ADMIN`, `NET_RAW`, `NET_BIND_SERVICE`, `NET_BROADCAST` and `SYS_PTRACE` |
| `pod.wrapper_args` | more arguments for the Exegol wrapper, of a fixed list that a refusal prints, such as `--hostname`, `--env` or `--no-my-resources` |

Behind a gateway with a VPN, a published port answers no caller with a private address, this machine among them, since the
answer has no way but the VPN.

An argument that begins with a dash is set with an equals sign: `magi set 'pod.wrapper_args=["--hostname", "ws-042"]'`.

**Tools.** What the image lacks comes from the operator's My-Resources directory, which a pod mounts read-only.
[provisioning.md](provisioning.md) says how a tool gets there, what Pod up installs by itself and [how a worker asks for
one](provisioning.md#installs-a-worker-asks-for).

## Goals

A run ends on its goals: what the engagement is for, each in one sentence. The planner reads them from the brief, best
written under its `## Goals` heading. The kind of work adds its default goal while no goal of the same kind, a result or
coverage, was ever stated:

| Kind of work | Default goal |
|---|---|
| flag hunt | a *result*: the flags the brief asks for are read |
| red team | a *result*: the objective the brief states is reached |
| every other | *coverage*: every target, component or subject is tested or set aside |

A pentest whose brief asks for one result therefore goes on once that is reached, until every target is tested. To have
it end at the result, withdraw the coverage goal. It does not come back.

The planner also states goals from what the run finds, such as an administration area, a payment flow or a customer
database. Each names the record it rests on, and three at most are open at once. A run ends without them, and its
documents list one that was not reached, unless you confirmed or reworded it yourself: then the run goes on until it is met.

In every mode but `ctf`, a goal that the planner or the kind of work stated counts only once the operator has confirmed
it. While none is in force and one waits for that word, the run asks before it starts any scout or handler.
What the planner proposes later is asked in Needs you, and nothing waits for the answer.
`magi goal confirm` confirms them, and the other `magi goal` commands add, reword, withdraw and reopen one.
`magi goal met` declares a result reached. Coverage is never declared: the run reads it from its targets, and one that
the coordinator gave up on leaves it unmet.

## Checks at a run start

A run start checks what the pod can reach before any worker starts. Two settings make it check more. What it does with a
failure is in [operating.md](operating.md#the-checks-at-a-run-start).

`roe.login_check` has each provided password account logged in once, at the run start or at the pass that takes it in,
so that a dead account is found before a worker relies on it:

```yaml
roe:
  login_check:
    url: https://app.example.com/login      # the login form, on a host in scope
    username_field: email                   # default: username
    password_field: password                # default: password
    success: "^Location: /dashboard"        # what the answer to a good login holds
```

`success` is an extended regular expression, read without regard to case and matched against the status line, the
headers and the body of the answer. The check sends one form and follows no redirect. It tries the accounts whose
`targets` cover the form's host and those that name no target. Set `login_check: false` on an account it cannot judge,
such as one that logs in through another company's identity provider.

`roe.egress_allow` lists the addresses the testing is expected to come from, such as those a client let through its
filters:

```bash
magi set roe.egress_allow "203.0.113.7, 2001:db8:1::/48"
```

When the list is set, the run start compares it with the address the pod itself leaves from, or its gateway where it has
one. On Docker's default bridge, and through most VPNs, that is a private address, which is translated on the way and which
no target on the internet sees. With only public addresses on the list there is then nothing to compare: the run journal
says that the address the target sees is not known here, and the run starts. Check that address yourself, from a shell in
the pod.

## The client's rules

Rules go into the brief as prose, and the planner turns them into settings when a run starts. Beside the settings of this
section it fills `roe.scan.headers`, `roe.scan.user_agent`, `roe.forbidden_paths`, `roe.depth`, `scope.login_only`,
`roe.sources.github_orgs`, `roe.crack_lists`, `roe.logins`, `roe.reserved_accounts` and `deliverable.min_severity`, where a
sentence says so. The run's log and journal name each with its sentence, and **Settings › Files** shows
[where every sentence of the brief went](operating.md#the-brief). What you take back or change stays so, until another
sentence of the brief says it. A value the engagement cannot take is asked before anything starts.

### Rules in words

These lists of `roe` hold sentences, of the brief or your own. The planner has the brief itself; the other sessions read
the lists with the rules of engagement:

| Setting | What it says | Who reads it |
|---|---|---|
| `roe.allowed` | what is permitted; a technique class may stand here too | every session |
| `roe.prohibited` | what is forbidden, in the same form | every session |
| `roe.about` | whose system it is and what the test is for, two sentences at most | every session |
| `roe.rating` | how the client rates findings, what he knows of or accepts already | the reviewer and the reporter |
| `roe.delivery` | the language, form, date and readers of the report | the reporter, and the reviewer of a document |
| `roe.contacts` | whom to call on the client's side | the reporter, and the reviewer of a document |

```bash
magi set roe.rating '["Known issues: missing HSTS on www.", "An order of another customer read is critical."]'
```

A sentence you change in the brief is added beside the old one, so take the old one out.

No code holds a run to a sentence of `roe.prohibited`, nor to one of the brief that became a
[standing order](operating.md#the-brief). The client's report lists the sentences of `roe.prohibited` as you wrote them,
under the rules that were given in words alone, and says that no record shows what became of them. So write them as the
client may read them. The other lists of this table and the standing orders do not reach that section: a ban the client is
to find there belongs in `roe.prohibited`. A rule that has a setting of its own, such as those below, is told with what
MAGI refused or counted.

### Steps refused for good

What the brief forbids altogether can be held by more than words:

```yaml
roe:
  refused:
    - {step: destructive, sentence: "No destructive action."}
    - {step: crack}
```

No worker takes a step on this list that MAGI can tell from its command; what it cannot tell is held by the rule in its
prompt. You are not asked for one, in any mode and whatever you approved before. The kinds are `noise`, `state-change`,
`destructive`, `active-interaction`, `disclosure`, `cred-use` (credentials the run found; those you provide stay in use) and
`crack`. Each stands for itself, and stopping a machine or a service is a `state-change`, so forbid every change with
`state-change` and `destructive`. To set the list by a command, write it on one line:
`magi set roe.refused "[{step: noise}, {step: crack}]"`.

A sentence that forbids only a part of such a kind ("no password guessing") goes to `roe.prohibited` instead.

### Cracking without a question

Every offline crack asks you first, in every mode, unless you named the word list. Write it into the brief ("A password that
has to be cracked is in `rockyou.txt`"), or set it:

```bash
magi set roe.crack_lists rockyou.txt
```

A crack that guesses from the pod's copy of that list alone then runs without a gate, with any rule files and without a time
limit. The file name is enough: `rockyou`, `rockyou.txt` and `rockyou.txt.gz` are one list, wherever the pod keeps it. "Passwords
may be cracked" names no list and changes nothing. A mask, another list or a combination still asks. Your denial of a hash and
`roe.refused` with `crack` stand over the list, and the run does not wait for a crack once nothing else is left to do.

### How often an account may be logged in to

A client may say how often one of his accounts may be tried, and name accounts that nobody may touch. Write both into the
brief ("At most three logins per account in 15 minutes. Leave `svc-backup` alone."), or set them:

```bash
magi set roe.logins "{tries: 3, minutes: 15}"
magi set roe.reserved_accounts "svc-backup, admin@corp.example"
```

MAGI then counts the logins of each account before they are sent, over all workers, tools and scans together. One that would
go past the number, or that cannot be counted, opens a `noise` gate that names the accounts and until when your answer holds.
The same password twice counts twice. A login with a credential that already worked there does not count. Give both numbers in
the brief: a sentence without the minutes stays a rule in words. A lockout policy that the run reads in a client's network
holds beside yours, the stricter of the two, and it holds alone where you set nothing. Without either no login is counted.

A reserved account is written as a name, `name@realm` or `REALM\name`, where the realm is a domain, a host or an address. A
name alone stands for every account called so. So does one with a realm for as long as the run has not met that realm, but for
the accounts that a host the run knows keeps itself: those of a web application, a database or the machine alone. Such a host may be
known by another name than the one you wrote, so give the realm as the scope names the host, or the name alone.
Nobody logs in to it, and a command that names it to give it a password or a group, to lock it or to delete it is refused, on
every target, in any mode and whatever you approved before. You are not asked. An account that you provide cannot
be reserved. To read its hash and to crack it offline is neither a login nor a change.

[`security.md`](security.md) says beside C7 which logins and which changes MAGI does not see.

## What the harness's own runs send

The harness scans a host and probes its web ports by itself, before a session works it.
[operating.md](operating.md#the-first-look-at-a-host) says what those runs do and for which kinds of work. The scope,
`roe.window` and `roe.blackout` hold for them as for a worker's commands. This section is about how much they send.

`roe.scan` holds their rates and limits. The target owner's file sets the defaults, and an engagement replaces any of
them:

| Key of `roe.scan` | What it bounds | Client | Program | Lab | Own |
|---|---|---|---|---|---|
| `tcp_pps` | port scans and other connections that are no web request, a second | 1000 | 300 | 5000 | 5000 |
| `http_rps` | web requests a second | 50 | 10 | 100 | 100 |
| `dns_qps` | name resolutions a second | 150 | 50 | 500 | 500 |
| `login_rps` | logins a second, in a check of default logins | 5 | 2 | 25 | 25 |
| `probe` | which inputs get test values | `safe` | `safe` | `all` | `forms` |
| `brute_force` | whether names are guessed under a domain | `off` | `off` | `permutations` | `permutations` |
| `default_credentials` | whether default logins may be tried | `off` | `off` | `gated` | `gated` |
| `never` | the [scans that never run](#scans-that-never-run) | `ext-dork` | none | none | none |

`roe.rate_limit_rps`, the limit the rules of engagement set for the whole engagement, stands above these rates. The
harness's runs take at most half of it together, and the workers' commands have the rest. Under a limit below 2 no such
run starts. Name resolutions are not counted, since they ask no target.

**The probe.** A test value stands in the path, the query, the body, a cookie a page set or a header the site's own
script sends. `off` sends none, `safe` sends them with GET alone, `forms` with GET and POST, but for a GraphQL mutation,
and `all` with every method, DELETE, PUT and PATCH among them, and mutations. A `POST` may create an object at the target,
such as an order or an account: under `forms` too, the session names in its hand-back what the run may have left. `all` is for a test environment whose
records may be changed and removed. No level uploads a file or sends a message to a WebSocket: these are listed, and a
session decides. The comparison of the test accounts sends no value and GET alone at each of these levels, and nothing
under `off`. To turn both off: `magi set roe.scan.probe off`. The listing of inputs then sends nothing but reads; at any
other level it asks a GraphQL endpoint that gives no schema by GET for it once by POST. What was not tried is recorded
with the reason.

**Names.** `brute_force` is `off`, `curated` for the pipelines' own list, or `permutations` for that list and variants
of the names already found.

**Crawls.** `crawl_depth` (2, at most 5) and `crawl_seconds` (180, at most 3600) bound each crawl of a web port. The
browser that loads a listing's pages runs for `crawl_seconds` more at most.

**Default logins.** With `default_credentials: gated`, the harness asks the operator before it tries the default logins
of the products it saw, once per seed, the wide scope entry they were found under. Each endpoint gets, once, the default
logins of its own products alone. How often one account is tried at one service, whatever names the service answers
under, is the target owner's `account_logins`: twice at most on a client's and a program's target, so that no account is
locked, and a product whose logins try one more often is left out there, Tomcat's manager among them. A lab's and the
operator's own have no bound (`unbounded`; a key left empty is a client's two). An engagement can only make it stricter, by
[a limit on logins](#how-often-an-account-may-be-logged-in-to), which holds for a host over all its services. What the check may
send of one name then counts for every account of the host. `off` asks nothing and tries nothing.

**Search engine and GitHub searches.** Two searches start by themselves on a domain and on the hosts the scope names,
where targets come from [an inventory](#a-wide-scope-an-inventory-before-testing), each once you ask for it.
`magi facet reopen <row> <step> <reason>` makes one again.

`ext-dork` asks a search engine for documents, sign-in pages, listings and error pages of the names, once the key of a
search service is set in `.env` and `roe.scan.never` does not list it, as a client's does until you take it off. It asks
one service, the first of this list whose key is there:

| Service | Variable in `.env` | What to know |
|---|---|---|
| [SerpApi](https://serpapi.com) | `MAGI_SERPAPI_KEY` | gives Google's results |
| [Serper](https://serper.dev) | `MAGI_SERPER_KEY` | gives Google's results |
| [Brave](https://brave.com/search/api/) | `MAGI_BRAVE_KEY` | has its own index and no `inurl:`, so the search for sign-in pages by their address is left out |

A domain takes ten queries at most, a list of hosts as many for every eight names, and a run ends at 200. The service
counts and bills them; MAGI keeps no account of them. The step's line says how many were sent, and what was not asked.

`ext-leaks` searches GitHub for the names, twenty searches a run, and scans the public repositories of the client's
organizations for secrets, once `roe.sources.github_orgs` lists one: `magi set roe.sources.github_orgs acme`. It needs
`MAGI_GITHUB_TOKEN` in `.env`; without it the run says so and finds nothing. With `roe.scan.verify_leaks: true` the
secret scans also try each secret they find against its provider. That is a use of a found credential that no gate asks
about: set it only where the rules of engagement allow it.

The search service and GitHub learn the names they are asked about, and GitHub the domain each named host was
registered under. Neither search is made for [names of the inside](#names-of-the-inside). A search service's key holds for
the whole stack: while it is set, each external engagement names its domain or its listed hosts to that service, unless its
`roe.scan.never` lists `ext-dork`. `scope.out` does not keep the service out.

### Bans in words and the scans

The scans the harness starts read no words. They are held by the scope, `roe.scan`, `roe.rate_limit_rps`, `roe.depth`,
`roe.forbidden_paths`, `roe.window` and `roe.blackout`. So the planner reads each ban, in the brief or in `roe.prohibited`,
against those scans before the first one starts:

- What a ban forbids whole goes on `roe.scan.never`, below. The run journal says which scan by which sentence. Take one off
  the list if you disagree: the same ban does not put it back.
- What a ban forbids in part ("no scans of the mail servers by day"), or may forbid, is asked before anything starts.
  Put the scans it means on the list, then approve; an approval lets the others start.
- Where the planner read nothing, for want of a binding or an answer that brings something or under `--no-planner`, you are
  asked too, but in `ctf`, with the scans that would start. The same goes for the end of a brief of more than 400,000
  characters.

A ban you write while a run goes on holds for its scans from the next start, when it is read. `roe.scan.never` holds at
once.

### Scans that never run

`roe.scan.never` lists scans by the name of their pipeline. A scan on the list starts for nobody, neither by the harness nor
by a session, and the change holds at once in a run that goes on; a scan already under way goes on to its end. The Settings
page shows every pipeline with what it does, to pick from.

```bash
magi set roe.scan.never ext-dork,ext-detect
magi set roe.scan.never "[]"                 # none: every scan may run
```

A list you write stands in place of the target owner's, an empty one too, so keep `ext-dork` on a client's list if no search
service is to hear of the client. A name that is no pipeline is refused with the names there are, by `magi set` and when the
file is read. What the list keeps out is said where it would have run: on the row of a domain, a network or the listed hosts
once a run, and on a host in the line of its step and in the report's "Not tested".

### The browser the requests name

The requests of the harness's scans, and those of the usual web tools in the pod, name one browser in their
`User-Agent`, the same for the whole engagement. The harness picks it from `content/browsers.yaml`. To send another,
such as a name agreed with the client, set it whole:

```yaml
roe:
  scan:
    user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0"
```

The next command of a running session sends the new name. A terminal that is already open keeps the old one in `$UA`.
`magi config show` prints the name in force.

The harness writes the name into the configuration of `curl`, `wget`, `httpx`, `nuclei`, `katana`, `ffuf` and
`feroxbuster` in the pod. Any other tool sends its own name unless the command passes `$UA`, which the workers are told
to do. Only the name is a browser's: a filter that looks at how a tool opens its connection still tells it from one, and
a few requests of nmap, nuclei and katana go under a name of their own.

A bounty programme may ask for a header that names you. `roe.scan.headers` lists such headers, which go wherever the
browser's name goes:

```bash
magi set roe.scan.headers '["X-Bug-Bounty: acme-7"]'
```

A tool sends them to every host it asks, a redirect's too, so put no secret there. The requests the harness itself makes to
advisory sites, web archives and Microsoft go without them. `Cookie`, `Authorization`, `Host` and `User-Agent` are refused,
and so is a value with a blank before a `#`, which some of the tools cut there. nmap's scripts send no such header.

## Endpoints you already know

The harness finds a site's inputs by itself. Endpoints you already know can be given to it, and are tested first, under
the same scope, rate and `roe.scan.probe`. There are two places, read at each run's start:

- **`brief.md`, under the heading `## Endpoints`.** One endpoint a line: `GET`, `POST`, `PUT`, `PATCH` or `DELETE` and a
  path or a URL, then its body if it has one, a JSON object or a form; or a URL alone. Write a parameter of the path in
  braces, with a value where you know one: `GET /invoices/{id=42}`. The section ends at the next line that opens with
  `#`.
- **`endpoints/<host>/`.** An OpenAPI 3 or Swagger 2 description, a Postman collection, or a text file of such lines.
  YAML is read from `.yaml` and `.yml` files. Other formats, such as a HAR or a Burp export, are left out.

A line that holds any other word is not read as an endpoint. A line that is one is tested, even when the prose around it
says not to: keep what must not be requested out of the section.

An endpoint belongs to the host of its URL or of its directory. A bare path in the brief goes to the only host of the
scope. With several hosts in scope, write the URL whole or put the file under the host's directory.

At the start, `coordinator.log` and the journal say how many lines read as no endpoint and which belong to no host of
the scope. At most 64 files of 4 MiB are read. A value that reads as a secret is replaced by a neutral one, and headers
and credentials of a collection are not read. What the probe did not send is under "Not tested" in the report.

The routes found by an audit of the target's source are used the same way, when the scope entry of the target, a single
host or URL, names the repository in `code`. They reach the first probe when the entry also waits for the audit, with
`after`.

## Test accounts and login-only hosts

A password or a hash the operator provides is a **test account**. It is an entry of `roe.provided_credentials`, and
`sharing` says how the targets may share it:

| `sharing` | When to set it | What the targets do |
|---|---|---|
| `shared` (default for a lab and own) | a user may be logged in several times at once, as with a directory account | each target logs in once for itself and keeps its session |
| `single-session` (default for a client and a program) | a second login ends the first, or a login needs a code or a second factor | one target logs in and records the session, and all use that session |
| `exclusive` | a target changes the account's settings, roles or data | one target at a time uses the account and its sessions |

On a lab, set `single-session` for an application that ends the first login at the second: left out, the targets would
log each other out. A host's own work and the work on each of its leads count as separate targets here.

```yaml
roe:
  provided_credentials:
    - username: alice@example.com
      secret_file: creds/alice.password
      role: buyer
      sharing: shared
    - username: bob@example.com
      secret_file: creds/bob.password
      role: buyer
      sharing: exclusive
      targets: [app.example.com]     # used there alone; none named: anywhere in scope
    - username: carol@example.com
      secret_file: creds/carol.password
      login_check: false
  roles: [buyer, seller]             # the roles to test; optional
```

`targets` names the entries of `scope.in` a login is for, and MAGI refuses it, with every session it yields, at any
other host. Another password tried under the same user name is not that login and goes on. Name them where the account
belongs to one application or the client allows it there alone. Leave them out for a login that is a start into a
network, such as a domain account, or name every host it needs, the domain controllers among them. A session that finds
a login worth trying elsewhere says so when it hands back; add the target, and it holds from the next call.

Access control is tested between accounts, so a host with a login needs two of each role. `role` names an account's role
in the application, in small letters; the accounts that name none count as one group. When the scan of a host finds a
login form, MAGI asks for the accounts it lacks: any at all, a second one of a role that has one, or two of each role
`roles` lists. It asks one question for all such hosts, and a host found later joins it. The hosts are worked meanwhile,
and none closes before the answer. Add the entries, with `targets` where they are for some hosts only, then approve; the
hosts they do not reach are asked about once more, together. A denial covers every host of the engagement, those found
later too: access control between accounts stays untested, and the report says so for each. On a lab the ask is denied at
once.

An entry added while a run goes, with `magi cred add` or by hand, comes in at the next pass: it is installed in the pod
and, where `roe.login_check` covers it, logged in once and used if that worked. If it did not, or the form gave no
verdict, or the testing window closed first, the entry stays out of use until the next start or an approved question,
and the run journal says why. While the host still lacks accounts, MAGI asks again and names it: correct the secret,
then approve, and it is checked once more. `magi cred add` keeps what the entry of a replaced secret says
besides, but for what it gives anew: `--role`, `--sharing` and `--targets`, each given empty to take it away. The web's form
gives those you touched, and the answer names what the entry says.

Any other edit of an entry is read at the next run start. Until then a target you added is open to the login, and the
hosts' accounts do not list it yet. A new `sharing` waits for a later start while a target still holds the account.

During a run a worker may ask that an account become exclusive. Once that is approved, MAGI writes `sharing: exclusive`
into the entry; setting it back is the operator's edit.

`scope.login_only` lists hosts the workers may reach only to log in, such as an identity provider that is not the
client's to have tested. Such a host is never a target and never probed. It cannot also be in `scope.in`: a file that
holds it in both is refused.

```yaml
scope:
  login_only:
    - login.microsoftonline.com
    - "*.okta.com"
```

## Names of the inside

Some scans tell others the names they are given: the web archives, Microsoft, the passive sources of host names, the two
searches above and the public resolvers. `scope.names` says whether they may be told the names of the scope.

| `scope.names` | What happens |
|---|---|
| `public` | every listed name and wildcard is looked for at those sources |
| `internal` | no such source is asked: those scans are left out, and names are looked up at the pod's own resolver |

Unset, the names are internal as soon as `scope.in` holds a private network or address, and public otherwise. So an internal
test needs no setting where its scope holds a network. One that lists names alone does:

```bash
magi set scope.names internal
```

A combined test, a public wildcard beside a private network for example, counts as internal until you say otherwise. The
row of the wildcard then says which scans were left out, and `magi set scope.names public` has them run. A row that
closed meanwhile takes them once you reopen it. Every listed name goes out then, those of the inside too, but for the
ones that end as no public name does, in `.local`, `.lan`, `.corp` and the like. To keep the others in, put the two
sides in two engagements.

The pod's own resolver passes on what it does not know. Without the client's DNS on the VPN, that is your provider's.

Behind a gateway with a VPN, the name decides who is asked, whatever server a command names:

| The name | Who is asked |
|---|---|
| under a Windows domain that you list as `ad_domain` or that the run found, under `.local` and the like, of a single label, or the reverse of a private address | the client's DNS server alone |
| under such a domain that is also a registered one, `acme.com` for example | the client's server first, then Cloudflare and Google if it has no such name |
| any other | Cloudflare and Google first, then the client's server if they do not have it |

So a name of the inside that nobody knows yet is told to Cloudflare or Google, a listed one too. Where that matters, list its
domain as `ad_domain` before the first run, or set `scope.names` to `internal`: every name and wildcard you listed is then
asked at the client's server, and the scans that ask other sources are left out. A VPN that names no DNS server leaves the
names of the inside without an answer. `magi gateway report` says which domains are asked at the client's server.

To have Microsoft alone not asked, put `login.microsoftonline.com` in `scope.out`.

## A list of hosts

A file of hosts goes into the scope with `magi scope import FILE`, with `magi new --list FILE`, or in the list field of
the web's create page. Each host becomes an entry of `scope.in`. `magi scope import --out` writes `scope.out` instead.
The file holds text of at most 32 MB, in one of two forms:

- a plain list, one host, address or URL a line;
- a CSV with a line of column names. MAGI reads the first column named `host`, `hostname`, `domain`, `name`, `url`, `ip`
  or `address` that mostly holds hosts, or the one `--column` names.

Only the host of a URL is kept, and nothing else of the file. The answer counts the hosts added and the duplicates, and
lists the refused lines by number with the reason. A range or a wildcard is refused here, for instance: add it with
`magi scope add`. The other lines are taken all the same. The command reads a file of the host, so it is not offered in
the web's console; the scope section of the engagement's Settings tab takes a file in its place.

`--first`, or `--list-first` on `magi new`, marks every host of the file as [named first](#what-the-client-named-first).

## What the client named first

Mark a scope entry with `first: true` when the client asked to have it looked at before the rest. Its hosts then stand
at the top of the list of hosts. Nothing else waits for it: to make one target wait for another, use `after`.

```yaml
scope:
  in:
    - kind: host
      value: pay.example
      first: true
```

`magi scope add in pay.example --first` does the same, also for an entry the scope already holds. In the scope lines of
`magi new --scope` and of the create page, write `first host pay.example`. To take the mark away, remove `first` from
the file.

Brief intake sets the mark where the brief names the target for it ("start with pay.example"). A priority in words alone
("our payment systems first") is put to the operator, who says which hosts are meant.

A host that entered the scope through a `scope` gate takes no mark, since the gate allowed a destination and made no
target. Remove its entry and add it again with `--first`.

## An autonomous system in scope

A scope stated as an autonomous system is listed as an `asn` entry, `AS` and the number. A pentest, an external surface,
a red team and a bug bounty take one, in `scope.in` or in `scope.out`:

```bash
magi scope add in AS64496
magi scope expand AS64496                                   # what the system announces; records nothing
magi scope expand AS64496 --prefix 192.0.2.0/24 --yes       # record this prefix; repeat --prefix for several
magi scope expand AS64496 --all --yes                       # record every new prefix of the same organisation
```

The entry covers nothing by itself: the operator decides which of its prefixes join the scope. `magi scope expand` asks
the public registries, from the operator's machine, which prefixes the system announces and who each is registered to.
It runs from the host's CLI only.

A recorded prefix becomes a `cidr` entry in the section that holds the `asn` entry. `--all` takes only the new prefixes
that are registered to the system's own organisation in the same registry; name the others with `--prefix` when they
belong. It leaves out a prefix whose holder was not read, and one run asks about 64 of them at most. The command records
all it was given or nothing, and refuses a prefix that is already in the other section.

Run it again later to see what changed. It lists the prefixes that are new and those the system no longer announces. A
withdrawn prefix stays in scope until `magi scope remove` takes it out.

## An Active Directory domain in scope

A flag hunt, a pentest or a red team can list an Active Directory domain by its DNS name:

```yaml
scope:
  in:
    - kind: ad_domain
      value: corp.lab
    - kind: host
      value: 10.0.0.10
```

`magi scope add in corp.lab --kind ad_domain` adds it. Every name under the domain is then in scope, but the entry is no
target. List the machines to work as entries of their own, the domain controllers first: MAGI does not add them. A name
that is both a web domain and an AD domain needs two entries, `domain corp.lab` and `ad_domain corp.lab`.

## A wide scope: an inventory before testing

`admission` decides what makes a host a target:

| `admission` | What becomes a target |
|---|---|
| `map` | each host the scope names, and each host recorded in a range, up to 256 a range; a gate asks about the rest |
| `inventory` | only a host that was promoted, whether the scope names it or a scout found it. Until then it is recorded in the inventory |

A range is a wildcard domain or a network of more than one address. An external surface uses `inventory`, and a flag
hunt `map`. A pentest, a red team and a bug bounty use `inventory` where the scope holds a range and `map` otherwise.
Named hosts beside a range then wait for a promotion too: set `admission: map` to have them worked at once.

`domain example.com` does not count as a range: write `*.example.com`, or set `admission: inventory`. The wildcard also
leaves the host `example.com` free to be promoted as a target of its own.

`inventory` is refused in the `ctf` mode, for a code audit and for OSINT.

Set the admission before the first run. Changed later with `magi set admission inventory`, it takes the ranges and the
named hosts that are not split or promoted yet: their handlers stop after the session in flight, and the work on their
leads is set aside.

`roe.depth` says how far the run goes:

| `roe.depth` | What the run does |
|---|---|
| `recon` | scouts and the harness's scans look; no handler starts and nothing can be promoted. What tests a target waits, default logins included; `roe.login_check` still logs your own accounts in |
| `testing` | what is promoted is tested |

An external surface for a client or a program starts at `recon`, everything else at `testing`.
`magi set roe.depth testing` turns it, in a live run too, and keeps what the recon recorded. `recon` needs
`admission: inventory`: a file with `recon` and `map` is refused.

`promote_after` says when the planner may propose promotions. With `seed`, the default, it may name a host once the
inventory of the domain, the network or the list of named hosts it belongs to is finished. With `all_seeds` it waits for
all of them. The operator's own `magi inventory promote` never waits.

How the inventory is built, read and promoted from is in [operating.md](operating.md#an-inventory-before-testing).

## Audit surfaces of a repository

A repository in scope can be cut into audit surfaces, each worked by a handler of its own. `tracks` says whether it is.
Without it, one handler audits the whole repository. It is on by default, but for a flag hunt and OSINT.

## The checklists a row is held to

A **row** is one unit of work of the run: a host, one of its leads, a repository, a range. A **checklist** is a list of
steps a skill keeps in `checklist.yaml`, and each step in force opens on the rows it applies to as a **facet**, a
question the row must settle before it closes as covered. On a host the steps about its ports, products and accounts
open on the host's own row, not on its leads. The steps about a domain's accounts open on the host that controls the
domain, wherever in it they got in.

A step about accounts is written `per: account`. Two keys say which accounts it is for:

- `right` is what the account can do: `logs-in` (the default), `runs` for one that runs commands, or `administers`.
- `at` is where: `host`, `service` for one service of the host such as a web application or a database, or `directory` for
  the directory the host serves. Left out, any place on the host will do.

Each account that runs commands or administers gets a step of its own. Accounts that only log in share one step for each
credential. The two keys go with `when: {has: account}` as well, which asks that some account holds that right. On a step
written `per: port` with `at: service`, the account must hold it at the service on that very port: the step opens once for the
service, however many accounts hold the right. The keys also go with a step about the whole host in the phase
`post-exploitation`, which otherwise opens once an account runs commands on it:

```yaml
- id: as-account
  title: The inputs asked again as this account
  phase: foothold
  per: account
  at: service
  closes: {fact: as-account, shape: names}
  do: Log in as this account and answer the places it reaches that it should not.
```

The kind of work names the checklists of its live targets, in `content/work/<kind>.yaml`:

| Kind of work | Checklists |
|---|---|
| pentest, external surface | every one but `lab-methodology` and `ot-ics-methodology` |
| flag hunt | every one but `ot-ics-methodology` and `external-methodology`, and its own step for what shows a goal reached |
| bug bounty | `internal-methodology`, `cve-research`, `web-recon`, `web-business-logic`, `cicd-methodology`, `llm-testing-recon`, `web-methodology`, `external-methodology` |
| red team | `windows-host-methodology` and `linux-host-methodology`, whose steps open once an account runs commands on the host, and its own steps: the sweep of a private range, the scan of a host's 1,000 most common ports, and what each account that logs in opens |
| code audit, OSINT | none |

An engagement can name its own list, which replaces the kind of work's. An empty list leaves only the kind of work's own
steps:

```yaml
checklists: [internal-methodology, web-recon, ot-ics-methodology]
```

`external-methodology` holds the steps by which the harness surveys a wide scope under `admission: inventory`. Without
it the harness starts none of those scans, and what is scanned is left to the scout of the range. A red team does not
have it by default and has the sweep of a private range alone, so name it beside the red team's own two when its scope is
a range.

A step the harness runs itself, such as the port scan, is settled by its run. An edit of a checklist or of this setting
reaches a live run at its next pass. A name that has no checklist stops the run as `content invalid`, and so does a
checklist file that does not validate. Correct it and start the run again.

## Dead ends a second session confirms

A session that gives up on a route records a **dead end**. One that says the route cannot work on this target at all is
only that session's word at first: it holds once a fresh session has confirmed it. `dead_end_claims` says which dead ends
are treated so: `structural`, these alone, or `every` one. A code audit has `every`, all other kinds of work `structural`.
To have each dead end of an engagement confirmed: `magi set dead_end_claims every`.

## Where files live

Each engagement is a directory on the host, `engagements/<owner directory>/<slug>/`, where the owner directory is
`clients`, `programs`, `labs` or `own`. The operator alone can read it. These are the files an operator opens or edits:

| Path | What it holds |
|---|---|
| `engagement.yaml` | the engagement's settings |
| `brief.md` | the operator's brief, which the planner reads whole and the other sessions [in parts](operating.md#the-brief) |
| `endpoints/` | documents that name the target's endpoints |
| `creds/`, `vpn/` | the secrets the operator provided |
| `gateway/` | what MAGI and the pod's gateway tell each other, with `pod.gateway` set, and the contents of the pod's web requests with `pod.gateway_tls: all` |
| `magi.db` | the ledger, a SQLite file, read through MAGI's own commands |
| `findings/`, `analysis.md`, `debrief.md` | the results |
| `writeup.md`, `report.md`, `executive-summary.md`, `inventory.md`, `ledger.md`, `dossier.md`, `deliverables/` | the other documents, by kind of work |
| `attachments/`, `evidence/` | on a code audit, the evidence files that `report.md` and `analysis.md` cite; `attachments/` goes with the report |
| `renders/` | the cuts of the report you made with `magi report render` |
| `transcripts/` | the record of each session |
| `coordinator.log`, `coordinator.out` | the log of the runs, and what a run started in the background printed |
| `planner.out` | what the planner's answers to you printed while no run was live, with the reason when one could not start |
| `workspace/` | the files shared with the pod, when `pod.workspace` names this directory; without that setting the pod's workspace is its own |

Archived engagements sit under `engagements/_archive/`.

*Read next:* [architecture/engagement-directory.md](architecture/engagement-directory.md), which lists every file with
what writes it, and the rules for archiving and deleting.
