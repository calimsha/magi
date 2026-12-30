# Reading the Scans — What the Runs Kept of a List or a Range, and in Which Order to Read It

Scope/ROE: reading is done in the pod and contacts nobody. The one request of your own is the comparison below, a GET
to an in-scope host at the ROE rate (`rules/core.md` §1, §2). A port scan, a word list and a payload are no part of it.

The runs already recorded each host's ports, products, certificates and detections. What is left for a reader is what
no pattern names: a reply that does not fit its host, a script that speaks to another system, hosts that belong
together. A list or a range is read in parts: the hosts your assignment lists are yours alone, and the others are another
session's.

## What the scans keep

Each step's line in the brief names its run's output directory, `/workspace/recon/<run>/`. What a run passed between
its commands lies beside it under the same name in `/workspace/pipelines/<run>/`. Read several files in one
`read_files`, search with `grep`, and take a table by `artifact_query`.

| Run | Kept | Holds |
|---|---|---|
| `ext-js` | `/workspace/pipelines/<run>/responses/<host>[_<port>]/<sha>.txt`, listed in `responses/index.txt` | the first 200 replies of each web host as the crawl got them, one line of the index a file with its URL and status |
| `ext-js` | `/workspace/pipelines/<run>/scripts/<host>[_<port>]/`, listed in `scripts/index.tsv` | each script the crawl fetched, with its status and URL |
| `ext-js` | `scripts.tsv` (`artifact_query`, kind `table`) | the requests the scripts build: host, other host, method, path, parameters; a line whose `state` is `read in part: …` is a script itself, cut at the crawl's byte limit: what the rest of it asks is in no line |
| `ext-js` | `replies.jsonl`, `trufflehog-js.json`, `jsluice-secrets.json` | the replies that are listings, error pages or debug pages; the secrets found, by their place |
| `ext-web` | `httpx.json` | a line an endpoint: status, title, server, technologies, certificate names, CDN |
| `ext-auth-surface` | `httpx-auth.json`, `nuclei-auth.jsonl` | the sign-in documents that answered, and the portals recognised |
| `ext-archive` | `urls.txt` (`artifact_query`, kind `url-list`) | every URL the web archives hold of the hosts; the ones worth a look are facts of each host |
| `ext-archive` | `answers.tsv` (`artifact_query`, kind `table`) | which archives answered for each name, in part too, and which gave no full answer, with why where it is known |
| `ext-dork` | `artifact_query`, kind `url-list` | every URL a search engine gave for the names; the ones worth a look are facts of each host |
| `ext-leaks` | `artifact_query`, kind `github-code-search`; `trufflehog.json` | the files of public code that name the hosts, with the fragments that matched; the secrets found in the organizations' repositories, by their place |
| `ext-tenant` | `tenant.json` | a line a domain asked for: what Microsoft told of its tenant and its sign-in and the resolvers of the tenant's names, a fact of the domain where it told something |
| `ext-tenant` | `tenants.tsv` (`artifact_query`, kind `table`) | for each name the domain asked for it, whether that one has a tenant, and what was not answered, with why where it is known |
| `ext-archive-check` | `httpx.json` | a line an archived URL that still answers: status, title, server |
| `ext-tls` | `tlsx.json` | a line an endpoint: subject, names, issuer, expiry, version |
| `ext-mail` | `mail.json` | the MX, SPF, DMARC and DKIM records of a domain as they stand; what they say is its `mail:` facts |
| `ext-mail` | `mail.tsv` (`artifact_query`, kind `table`) | what was not answered for, with why; while `answered` is empty the domain's DMARC policy is not known |
| `ext-ports` | `naabu.json` | the open ports of each address |
| `int-ports` | `ports.json`, `services.xml` | the open ports of each address, and the services on them |
| `int-smb` | `smb-null.log`, `smb-guest.log` | what nxc printed of each file service for a null session and for the guest: its shares with their remarks and what may be done there; the password policy |
| `int-ldap` | `ldap-anonymous.txt` | a record a naming context: how many entries a bind with no login lists, 50 at most, and their classes, with no entry's name |
| `ext-resolve` | `dnsx.json` | the addresses and CNAMEs of each named host |
| `ext-resolve`, `ext-takeover` | `answers.tsv` (`artifact_query`, kind `table`) | for each name whether a resolver answered for its domain, with why where none did, and where one knows no such domain |
| `ext-detect`, `int-detect` | `nuclei.jsonl`, `nuclei-network.jsonl` | the templates that matched, each with its request and URL |
| `ext-takeover` | `dnsx-cname.json`, `dnsx-ns.json` | the addresses with the chain of CNAMEs of each name, and the nameservers of each that has its own |
| `ext-takeover` | `nuclei-dns.jsonl`, `nuclei-takeover.jsonl` | the names whose CNAME leads to nothing or whose nameservers fail; the provider's pages that say nothing is registered there |
| `ext-exposed` | `nuclei.jsonl` | the files found that should not be served, each by its URL, with no text of it |
| `ext-exposed` | `refused-names.json` | the names refused before the list was asked, each by its URL: a firewall's, and the hosts behind it were asked for no other; where a made-up name (a dot and twelve letters) is refused beside it, the server's own rule on every name that begins with a dot, and it was asked the rest |
| any that asks web pages | `refused-again.json` | the hosts that refused, once the run was over, the page they had answered with before: they are closed, and that the run found nothing there does not count |

Hosts whose names count as internal, those of the client's inside network, have no run of `ext-passive`, `ext-archive`,
`ext-tenant`, `ext-dork` or `ext-leaks`, which tell a third party what they are given. That is no gap to fill: ask nobody
outside for them.

A file that is absent or a run with no result says nothing of its hosts: name it in the hand-back, never read it as a
clean result. Nor does a name with no line in `dnsx.json` whose `answered` is empty in `answers.tsv`.

## The order

1. **The stored replies and scripts.** They hold what the one-line records leave out. Go through `index.txt` for the
   replies whose status or path stands out among the host's own, then open those. In the scripts look for the other
   hosts and the API roots they name, keys and tokens, routes of an administration, comments and version strings. The
   hosts of one product share their scripts: read one set and check the others for what differs.
2. **The archived URLs of the hosts that refused every page.** They are the one source of what lies behind: the
   applications, API paths and parameters their names give away. They are read and never requested.
3. **The single addresses.** An address that answers under no name of the list, a port that only one host of a group
   has open, a certificate whose names belong to another host. They are few, and nobody named them.
4. **The rest by group.** Order the lines of `httpx.json` by title, server and technologies. A group is read once; a
   host that differs from its group is read alone.

## What is compared with what

An answer stands out only against another answer, so compare before you record.

| What stands out | Compare it with | It is a signal when |
|---|---|---|
| A reply to a request that carried a header (a host name, an origin, a forwarded address) | the same request without the header | the two replies differ in more than a date, an identifier or a nonce |
| A page served under a name | the same request sent to the host's address, and to its other names | the address or another name shows a different site, or one that the name's own page withholds |
| A status, a title or an error | the same path on another host of the group | this host alone answers so |
| A page called a listing, a trace or a debug page | the stored reply itself | the reply shows it, and is no documentation page |

Use the stored reply for either side where there is one. Send the missing side with `request`, up to 20 a call; for the address
side, `at` keeps the rest of the request the same. An address or a name outside the scope is not asked.

## What is written down

Conclude in one line a host: what you read of it, what stands out and with what it was compared, or that nothing does. That
line is its **reading**, `read` in `record_inventory`, several hosts a call: record it as you finish each group, since a
host left without one goes to another session. Of hosts that are one thing seen many times read one and give the others
`as <host>`. The line decides what else is recorded:

- **A signal** is `record_lead`: the claim names the host, `saw` gives the file or the URL and the other side of the
  comparison. The same doubt about several hosts is one lead that names them. The lead costs no call of the budget.
- **A fact the runs left out** (a product, a version, a second name) goes in `record_map`, up to 50 hosts a call: gather
  a group's facts, then record them together. A fact a run recorded is not recorded again.
- **An asset the inventory lacks** goes in `record_inventory` (`references/asm-inventory.md`).
- **Nothing** more is written of a host that shows nothing, and no reach or route of any.

**Completion**: each host of your part has its reading, and each signal is a lead. **Hand-back**: in `summary`, what spans
your part, such as which hosts belong together, and what you could not do, with no lead, no fact and no host's line
repeated: the planner reads it whole beside the readings.
