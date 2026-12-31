# Owned Exposure Inventory — Passive Sources, Resolve and Class, Bounded Census

Scope/ROE: passive sources are ungated; everything that sends a
packet to a client host stays inside the scoped items, at the ROE rate (`rules/core.md` §1, §2). The judgment
(what is unmanaged, what is risky) goes in the hand-back.

**Deliverable**: `record_inventory` entries, one per asset, up to 200 a call. The fields are the columns of the
inventory:

| Field | Holds |
|---|---|
| `asset` | a hostname, an address or a service's URL |
| `resolves_to` | the addresses or CNAME targets it resolves to |
| `provider` | the CDN, hoster or SaaS in front of it |
| `asn_org` | the organisation that announces its address |
| `sources` | where it was seen: `ct`, `subfinder`, `amass`, `dnsx`, `rdap`, `tenant` (a sign-in server), `mail-records` (a domain whose mail records were read), `register`, a dataset's name |
| `cls` | the ownership class: `in`, `owned`, `third-party`, `unknown` |
| `evidence` | what shows the class |
| `live` | whether it answered a probe of the census |
| `services` | the classes of service the census saw: `web`, `mgmt`, `vpn`, `mail`, `db`, `devops` |
| `bucket` | the register diff: `managed`, `unpatched`, `unmanaged`, `stale` |

An entry without a source and a class is unfinished. Recording an asset again merges into its entry, so each
stage adds what it learned to the entries of the one before. An entry is no target: recording it probes nothing and
brings nothing into scope.

`record_map` holds a live host's technical facts (ports, services, versions), up to 50 hosts a call; `record_inventory`
holds the asset and its class. Raw tool output stays under `recon/`.

The three stages below run one at a time, each a session of its own: the coordinator starts them in order, and your
assignment names which one you run. The hosts the scope names have none of them: the scope made their
inventory. Record everything as you go, since the
next stage reads the ledger, not your notes.

## Stage 1. Passive sources (no contact with the client)

Seeds first: collect, from `engagement.yaml` scope and the brief, root domains, CIDRs, ASNs, brand and product
names, acquired companies. Ask the operator (`gate_request(kind="operator")`) for the client's asset register or CMDB
export when none exists. Each seed is in scope or flagged for a
`scope` question; nothing starts from an unlisted seed.

On a domain the harness ran the discovery pipelines before this stage: `ext-passive`, `ext-archive`, `ext-tenant`, `ext-brute`
where `roe.scan.brute_force` lets it. The names they found are entries already, those of the web archives with source `archive`.
On a row that lists no step, a scout starts them (`pipeline_list`).

Where your task says that the names count as internal, they are of the client's inside network, and nobody outside is told
them: none of these ran but `ext-brute`, and you ask no source of the table below for them, nor a public resolver.
`lookup` asks the pod's own. Say in the hand-back that the public sources were not asked.

| Source | Command / endpoint | What it gives | Caveat |
|---|---|---|---|
| Certificate transparency | `curl -s 'https://crt.sh/?q=%25.example.com&output=json' \| jq -r '.[].name_value' \| tr 'A-Z' 'a-z' \| sort -u` | Hostnames in issued certs, incl. internal-looking names | crt.sh is rate-limited and intermittent; retry later, do not hammer. Wildcard/SAN names of *other* customers appear on shared CDN certs |
| Passive DNS / subdomain aggregators | `subfinder -d example.com -silent -o recon/example-subfinder.txt` (default passive sources); `amass enum -passive -d example.com` | Historic and sibling names | Sources needing API keys are operator-supplied; a name seen once may be long dead |
| ASN → prefixes | RIPEstat `https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS64496`; `whois -h whois.radb.net -- '-i origin AS64496'` | Announced prefixes of an ASN the client owns | The announcing AS may be a hoster or the client's ISP; ownership still needs evidence |
| RDAP/WHOIS | an IP or ASN: `curl -sL https://rdap.arin.net/registry/ip/<ip>` (redirects); `whois example.com` | Registrant org, registrar, NS | rdap.org is unreachable here; privacy-redacted for many domains. A pod's gateway refuses `whois` (port 43) |
| Client DNS records | `dig +short NS/MX/TXT example.com`; SRV: `_sip._tcp`, `_autodiscover._tcp`, `_submission._tcp` | Mail, voice and SaaS providers; SPF `ip4:`/`include:` ranges the client declares as its own | Records show intent, not the live estate |
| Internet-scanner datasets (Shodan/Censys/FOFA, operator keys) | per-tool CLI/API | Banners, certs, historic services | A **hypothesis**: stale and cached. Record `sources=<dataset>` and leave `live` unset; confirm live with your own in-scope probe before it becomes a fact |
| Code and leak sources | `skill_ref('osint-methodology', 'subject-footprinting')` | Hostnames in public repos, configs | Passive; same ownership rules |

`ext-passive` asks the certificate logs and the passive DNS; the commands are for the other sources, for reading and for
a single lookup by hand. Under `roe.depth: recon` a command given a name or an address of the scope is refused, but
those `roles/scout.md` lists: `lookup` asks for a record, `request` for a page of a host in scope. Record every name
with `record_inventory`, its `sources` set and its `cls` left `unknown` until stage 2 classes it.

`ext-dork` and `ext-leaks` ask a third party with the operator's key, never the client, for a domain or for the names
the scope lists. The harness runs each where the operator asked for it: `ext-dork` once a search engine's key is set,
`ext-leaks` once `roe.sources.github_orgs` lists an organization of the client, and neither while `roe.scan.never` lists it. Where your row lists steps and one of the
two is not among them, it was not asked for: leave it out of your hand-back. Where your row lists no step, start those
`pipeline_list` shows available. `ext-dork` sends curated dorks for documents, sign-in pages, listings and
error pages. Its URLs are a `url-list` artifact selected like `ext-archive`'s. `ext-leaks` searches GitHub code for the
domain and the names (in-scope hostnames become inventory entries, source `github`), twenty searches in all, and in the
pod trufflehog scans the organizations' public repositories **without verifying**, since verifying tests a found secret
against its provider: only when `roe.scan.verify_leaks` is true. A match is a flagged repository component
(`leaked-secret-unverified`, or `leaked-secret`) with a pointer, never the value; it is a lead to check, not a finding,
and using a found credential needs the `cred-use` gate. The scan may take an hour and no session waits for it. The line
of `ext-dork`'s step says what its run asked and left out.

**Completion**: raw outputs kept under `recon/`; one merged, de-duplicated name list; every name recorded with at
least one source. **Hand-back**: in `summary`, the sources read, the count recorded and what no source could reach.

## Stage 2. Resolve and class

The harness's `ext-passive` and `ext-brute`, on a domain, and `ext-resolve`, on the hosts the scope names, resolve with
dnsx at the `roe.scan` rate (`dns_qps`) against pinned public resolvers (Cloudflare `1.1.1.1`, `1.0.0.1`; Google
`8.8.8.8`, `8.8.4.4`), and against the pod's own alone where the names count as internal; a scout names none itself.
Behind a gateway the gateway decides which resolver is asked, whatever the command names.

- Some resolvers refuse some networks (Quad9 refuses queries from France), and a REFUSED answer says nothing of whether
  the name exists: the name is untested, not absent. A dnsx you type asks the pod's own resolver: retry such names, but
  no internal one, against the public resolvers above (`-r`) before you count them.
- The harness records a name only when its dnsx line says NOERROR. dnsx prints none for a name that does not exist, nor for
  one whose server fails or refuses, so one name of each domain of which it brought none is asked for with `dig`, 50 a run.
  Where no resolver answers for it, the run's `answers.tsv` gives its names with why (`REFUSED`, `SERVFAIL`, `no reply`):
  they are untested, not absent. A run that got no answer for any of its domains has failed.
- `<resolver> knows no such domain` in that table is an answer: the names do not exist there. For an internal name it is
  most often the wrong resolver, as when a VPN is not up: say so in the hand-back.
- A name that failed while another of its domain has a record is told nowhere: `lookup` one that you expected to exist.
- Record each CNAME chain in `resolves_to`. A CNAME whose target does not resolve, or points at a deprovisioned
  provider resource, is a takeover *candidate* (`bucket` `stale`): confirm with a read-only lookup plus the
  provider's unclaimed-resource response and hand it to `skill_ref('web-config', 'takeover-cloud')`. Claiming it is a
  `state-change` on infrastructure the client does not control: never.
- Map addresses to ASN/org (`whois`, RDAP) for `asn_org` and detect fronting: addresses inside published CDN
  ranges (`https://www.cloudflare.com/ips/`, `https://ip-ranges.amazonaws.com/ip-ranges.json`,
  `https://api.fastly.com/public-ip-list`) are a **third-party edge** (`provider`): you test the client's service
  *through* it, you never scan the edge range. Origin work → `references/origin-and-cdn.md`.
- Brute-forcing subdomains is `ext-brute` only: the scan policy decides, and no gate is asked ("Funnel rules" below).
  Passive sources and CT usually suffice.

### Ownership class (the decision that gates everything else)

| Evidence | Strength |
|---|---|
| Name is under a scoped domain **and** resolves into a scoped CIDR | Strong → in scope |
| Name under a scoped domain, resolves to a third-party/provider range | Strong ownership, third-party hosting: the *service* is yours to test through the provider; the provider's edge is not |
| Address inside a prefix announced by the client's ASN with client-org RDAP | Strong |
| Certificate subject organisation or SAN set matches the client | Medium — ask before probing |
| Shares an IP, reverse-DNS pattern or hosting provider only | Weak → unknown; record, never scan |

Record the strong/medium/weak call and its evidence in `evidence`: `cls` is `in` for an asset a scope entry covers
(a name of the scoped domain hosted by a provider included, with `provider` set), `owned` for strong evidence that
the client owns it when no scope entry covers it, `third-party` for a provider's own host, `unknown` for medium and
weak. An asset of class `owned`, `third-party` or `unknown` is raised with `gate_request(kind="new-host", host=…)`
by a role that has it and named in the hand-back by one that has not; you carry on with in-scope rows meanwhile.

**Completion**: every entry has a class with its evidence, its addresses, and its `provider` and `asn_org` where
known; every CDN-fronted in-scope host has an origin verdict. **Hand-back**: in `summary`, the counts per class and
the entries whose class is a question for the operator.

## Stage 3. Bounded census (in-scope addresses only, at the ROE rate)

The harness runs the pipelines the row's steps name before this stage, and each step's line in your brief says how its
run stands. A step closes on its run, with a result or with why it has none: no session starts one, answers it or says it
does not apply. What the runs recorded of each host is read afterwards, in parts, by other sessions
(`references/reading-the-scans.md`). By hand only a single-host re-check.

`ext-default-login` and, on a private network, `int-default-login` are the last of these steps, under
`roe.scan.default_credentials: gated` and `roe.depth: testing` alone. The harness asks the operator and runs them on his
approval: you start neither, ask for neither and try no login in their place.

`ext-auth-surface` asks each web endpoint, with GET alone, for `/.well-known/openid-configuration`,
`/.well-known/oauth-authorization-server`, `/saml/metadata`, `/.well-known/security.txt` and
`/.well-known/change-password`, and keeps the replies that answer (200, 204, 301, 302, 401, 403), one fact per path;
nuclei's `login`, `panel`, `sso` and `oauth` templates that send GET alone name the products, and `ext-detect`, which
follows it, looks for their known flaws. It runs only the templates whose every page is one of those documents or one that
two of the templates or more ask for: a product neither it nor `ext-web` recognises, whose page lies at an address of its
own, is not named, and its handler looks once the host is promoted. It sends nothing to a
login form and tries no credential: a template that sends a login of its own, or that cannot be judged, is left out.

`ext-takeover` looks at every name of the seed for one that another could take over. The resolvers of stage 2 are asked for the
address, the chain of CNAMEs and the nameservers of each: a CNAME whose target no longer exists is the fact
`nuclei:detect-dangling-cname`, with the target in the entry's `resolves_to`, and a name whose nameservers fail or refuse
`nuclei:servfail-refused-hosts`, which a resolver's own failure gives too. Where the chain leaves the domain the name was
registered under, the start page is read, on ports 80 and 443 where each answered, for the words by which a provider says
that nothing is registered there. A host that refused every page or stands closed is asked no page, so of it only the DNS
speaks. The nameservers are recorded nowhere: `dnsx-ns.json` in the run's output holds them, for you to check whether each
one's own domain is still held. The run claims nothing and registers nothing at a provider, and neither do you: claiming is a
state change on infrastructure the client may not control, and the gate policy blocks it. The checks that settle a
candidate are `skill_ref('web-config', 'takeover-cloud')`.

`ext-exposed` goes last and asks each web endpoint that answered for thirty files and pages that should not be served: `.git`, `.svn` and `.hg`, `.env` and credential files, configuration, backups and dumps at the root, status pages
(`listed.tsv` in the run's `/workspace/pipelines/<run>/` holds them). It asks nothing of a host that refused every page nor of
a key store, and stops at the first of two names a firewall refuses, for that host and those behind the same address or CDN:
the run's `unseen.txt` names them, and they are "refused by a firewall, not seen", never clean. `run_check` refuses these names
there too. An endpoint its `ruled.txt` lists refused a made-up name that begins with a dot as well, a rule of its server's own:
it was asked the rest of the list, and of the pages of `dot-names.txt` it is "not seen". A match is a `nuclei:` fact with the
file's address and none of its text. Do not open the file to see what it holds:
name the address in a lead where the host's place in the list does not say it already. A secret in one is recorded by a
pointer and never used, and a repository, an archive or a dump is not downloaded.

`ext-archive` asks the web archives (Wayback, Common Crawl, urlscan), never the client, for a domain and all under it.
Of the hosts the scope names, a registered domain that holds several is asked for once, and the others, with every one under
a cloud's own domain, by name; what an archive holds of a host out of scope is dropped. The harness records per host at most 50 archived URLs worth a look, with
a pointer into the full list, which `artifact_query` with kind `url-list` reads. On a domain it ran before stage 1 and
recorded the new names it found, source `archive`: stage 2 resolves them with the others, and the runs of this stage ask
those that resolved. The step's line names each archive that gave no full answer, `(in part)` where it holds more than one search
gives, `(refused for its rate until …)` where it stopped answering, and its `answers.tsv` for which names:
of those, a host with nothing archived says nothing. `ext-archive-check` asks for each recorded URL once, but for a host
that refused every page: there the archives are the one source of what lies behind. Read its URLs and never request them.

`ext-tenant` asks Microsoft's public sign-in service, never the client, whether a domain has a tenant and how it signs in:
the domain of a wildcard, and the one each name was registered under, unless it is a cloud's own or excluded, twenty a run.
The answer is the fact `tenant:microsoft` of that domain. Two domains with the same `id` are of one tenant, and nothing else
says so: Microsoft tells nobody the other domains of a tenant. `none` is Microsoft's word that it knows no tenant of that
domain; `not told` after `id` or `sign-in` says that it gave no answer. A domain with no such fact was not asked or not
answered for, and the run's `tenants.tsv` says which and why. Where sign-in is `federated` the fact names the server it is
handed to, `federation`, and that server is an entry of its own, source `tenant`, with the fact `tenant:federation` that
names the domains: stage 2 resolves and classes one under a scoped domain as any other name, and one no scope entry holds is
the operator's to add. The resolvers are asked too, for where `autodiscover` of the domain points and for its two Exchange
Online DKIM selectors, whose target holds the tenant's own `name`. With that name the fact lists those of the tenant's hosts
that resolve: its `sharepoint`, and as `mail` those that have an MX. They exist, and no more is known of them: a SharePoint
may have been renamed since. They are Microsoft's, no entry of the inventory and never yours to ask, and where the domain's
own mail goes is `ext-mail`'s to say. No `name` means that no DKIM record gives one, and `resolvers` in `tenants.tsv` that a
lookup had no answer. A session asks Microsoft nothing: a request that names a person's address there tells whether the
account exists, and that is a handler's work behind its gates.

`ext-js` crawls each web host on its own name (`roe.scan.crawl_depth`, `roe.scan.crawl_seconds`, 200 requests a host),
records the endpoints its scripts name as facts of the host and scans the first 200 responses stored of each for
secrets. A site whose root redirects on its own host is crawled from the address the redirects end on. One that redirects
to another host, or to a port or scheme of its own that the run was not given, is crawled no further than that reply, so
no fact of the run speaks of what lies behind it. A match is a `leaked secret` fact with a pointer into the stored
artifact, never the value,
`unverified` unless `roe.scan.verify_leaks` is true. Its location reads `script <sha12> line N, at <url>`, the URL left
out where it holds the value: the response is in the pod, under the run's
`/workspace/pipelines/<run>/responses/<host>[_<port>]/<sha>.txt`. `artifact_query` with kind `trufflehog-json` and the host
returns `not scanned: N stored responses` for a host that had more. A secret is a lead for the host's handler, who
proves what it reaches with the least request that shows it, and no finding. jsluice reads the scripts of the crawl as
well, with no request more: a secret it alone names is a `leaked secret` fact that gives the script's file in the pod
and its URL, and what the scripts ask for is the host's `scripts` fact, `requests N, endpoints M, hosts K a;b`: the
distinct methods and paths of the host's own name that take a parameter, all of them, and the other hosts named, which are in no scope
for it. `cut` after them says a script was cut at the crawl's byte limit or the reading was stopped, and the numbers are a floor.
`artifact_query` with kind `table` and the host lists each request (`to`, `method`, `path`, `params`), and each script that
was cut on a line of its own (`q="state=read in part"`).

The run also reads the crawled replies for open listings, error pages that show a trace or a path and debug pages, with no
request more: the host's `reply:listing`, `reply:error-text` and `reply:debug` facts, `replies N, status S, urls a;b`, the
status of the first and at most ten URLs. The page itself is in the run's `responses/`. A documentation page that shows a
whole trace reads as one, so open a URL before you build on it. A journal entry that the crawl's replies were `not all
read` means a missing fact says nothing.

On a domain seed, `ext-mail` asks the resolvers of stage 2 for its MX, which the domain's entry records, and for what it
publishes about mail in its name, which are facts of the domain. `mail:spf` says how the record ends, with the first five of
its `includes`. `mail:dmarc` is the policy that holds: the domain's own, or the one `from` a name above it, up to the domain
it was registered under, with `testing` for `t=y` and what weakens it. `mail:dkim` counts the keys of the selectors held
under `_domainkey.<seed>`; with none known or answered there is no such fact, since selectors cannot be listed. `no record`
is a resolver's answer: what nobody answered for is no fact, and the run's `mail.tsv` says what and why. A value that opens
with `internal` is of a domain the inside alone resolves, and says nothing of mail from outside. The records themselves are
in the run's `mail.json`; how to judge them, and what the run leaves out, is `skill_ref('phishing-methodology', 'email-authentication')`. Then
`ext-mail-probe` reads each in-scope MX host's banner, EHLO commands and STARTTLS certificate on 25, 465 and 587, sending no
message.

Full 65535-port sweeps, UDP beyond a targeted list (500/4500 IKE, 161 SNMP, 53, 123, 5060, 1194), and any sweep
that touches more than about ten live hosts are `noise` gates. Pipelines are jobs writing to `recon/`
(`rules/core.md` §4). Honeypot tells (hundreds of open ports, identical banners across unrelated ports) are
recorded and the host is not escalated until a human has looked.

Triage each live service: *expected* (matches the register and purpose), *management/legacy*
(→ `references/perimeter-services.md`), *edge appliance* (→ `references/edge-appliance-assessment.md`),
*web application* (→ web skills), *cloud service* (→ cloud skills). Record `live` and `services` on each entry, the
ports and versions no run recorded with `record_map`, and the register diff in `bucket`:

| Bucket | Meaning | Reported as |
|---|---|---|
| `managed` | In the register, current | inventory only |
| `unpatched` | In the register, version/EoL problem | finding via the appliance or service reference |
| `unmanaged` | Not in the register, strong ownership evidence | "unmanaged Internet exposure" finding with the evidence chain |
| `stale` | Name resolves nowhere or to a released provider resource | hygiene finding; takeover candidate if the CNAME dangles |

**Completion**: every entry has a class and a bucket; every unknown asset has been raised as `new-host`/`scope` or recorded as `unknown` with the
question put to the operator. **Hand-back**: the register diff and the exposure worth a follow-up in `summary`. A census too large for one session records what it probed and says in `summary` what is
left, for the operator to run the stage again.

## Funnel rules

A promoted host row may stand for a cluster: its brief says how to record the siblings.

**Brute force policy.**

Subdomain brute force runs only through `ext-brute`, and only when `roe.scan.brute_force` is not `off`. The
pipeline uses the curated list, adds permutations of found names only under `permutations`, removes the answers
of a zone that answers for every name, and queries the resolvers of stage 2. A scout never picks a word list or a resolver.
