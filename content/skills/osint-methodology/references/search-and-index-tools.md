# Search Indices and Collection Tools

Scope: third-party indices and tools that answer "what does the subject run, own and expose?" without a packet
reaching the subject, and the line each crosses. Domain, DNS, CT and ASN basics are
`references/subject-footprinting.md`; breach corpora are `references/breach-credential-exposure.md`. Check each tool
with `command -v`; a missing tool or key is a prerequisite for the hand-back, never a reason to use another source
class (`rules/core.md` §5). Grade what comes back (`references/collection-cycle-and-grading.md`).

## Two questions before any tool runs

1. **Who sees the identifier?** Typing a subject's email, name or domain into a web service or API discloses it to
   that service. The class of service must be one the brief authorises, and a key must be the operator's.
2. **Whose server answers?** A stored result from a scan index or archive is passive. A live request to the
   subject's own host (a resolver query to its authoritative name server, a fetch of its page or file, a tool's
   "scan now" button) is `active-interaction`: raise the gate instead of running it
   (`rules/core.md` §2).

## Internet-scan indices

Shodan, Censys, FOFA, ZoomEye and Netlas hold banner, certificate and HTTP snapshots collected by their own
scanners. Reading them is passive; each result is true for its snapshot date only (grade B for that date).

| Question | Shodan filter | FOFA / Censys form |
|---|---|---|
| What does a netblock expose? | `net:203.0.113.0/24` | FOFA `ip="203.0.113.0/24"`; Censys `ip: 203.0.113.0/24` |
| What does an organisation's ASN hold? | `asn:AS64500` or `org:"Example Corp"` | Censys `autonomous_system.asn: 64500` |
| Which hosts present the subject's certificate? | `ssl.cert.subject.cn:example.com` | FOFA `cert="example.com"` |
| Which hosts share a favicon or title? | `http.favicon.hash:<mmh3>`, `http.title:"..."` | FOFA `icon_hash="<mmh3>"`, `title="..."` |
| What name does a host carry? | `hostname:example.com` | FOFA `domain="example.com"` |

Filter names change; read the service's current search documentation before building a query set, and record the
exact query and date in the evidence header.

- A hit on a shared favicon, certificate or banner is a *lead* for attribution, not a link: hosting providers and
  CDNs share all three. Confirm with a second independent link (registrant, nameserver, analytics ID).
- The on-demand scan, crawl or "request rescan" features of these services probe the subject's host: never used
  here.
- Exposed services found in an index are map facts (`record_map`); testing them is not this skill's work.

## Domain ownership pivots

- **Reverse WHOIS and registrant pivots** (ViewDNS, WhoisXML and DomainTools-class historical WHOIS): only
  unredacted registrant organisation, email or phone values pivot, and GDPR redaction has emptied many. A pivot on
  a redacted privacy-service value joins strangers' domains: never a link.
- **Shared infrastructure as a second link**: common nameservers, a shared Google Analytics / AdSense / GTM ID or
  tracking token (found by source-code search indices such as PublicWWW, or in an archived page), a shared TLS
  certificate serial or SAN list. Two of these, or one plus a registrant match, tie two domains to one owner.
- **Passive DNS and CT** give the records without asking the subject's name servers. Subdomain tools run in their
  passive-source mode (`subfinder`'s default sources, `amass enum -passive` where the installed version has it;
  read `--help`): a mode that resolves, brute-forces or zone-walks asks the subject's DNS and is an operator
  decision.
- **Archives**: Wayback's CDX API lists every captured URL of a host without touching it:
  `https://web.archive.org/cdx/search/cdx?url=example.com/*&output=json&collapse=urlkey&limit=500`. Common Crawl's
  index serves the same purpose for large sites.

## Corporate and legal registries

Registries are grade A for what they hold on their filing date.

| Need | Source class |
|---|---|
| Legal entity, status, directors, filings | the national register (Companies House in the UK, SEC EDGAR for US filers, national commercial registers elsewhere); OpenCorporates aggregates many, grade it B |
| Parent and subsidiary links | GLEIF's LEI records (relationship data) |
| Beneficial ownership | registers where public access still exists; several EU registers closed general public access after the CJEU ruling of 22 November 2022, so absence from a register is not absence of an owner |
| Trademarks and patents | WIPO Global Brand Database, EUIPO eSearch, USPTO trademark search, Google Patents |
| Sanctions and watch lists | OFAC SDN and the EU consolidated list: a match is a *lead* with a name collision risk, graded as such |
| Domain contacts for a legal entity | the entity's filings and policy pages beat WHOIS |

Court indexes and property records are people-search sources: the ROE decides them (`references/people-and-social.md`).

## Username and account tools

- **Sherlock, Maigret** request public profile pages of listed sites; Maigret works from a username alone and
  needs no API key. These are one passive request per third-party platform. The pattern of sites matters more than
  one hit (`references/subject-footprinting.md`).
- **WhatsMyName**: its site-check dataset is embedded in other tools and the project is no longer maintained, so site
  entries age: re-check a "found" or "not found" claim by hand
  before grading it above C.
- **holehe-class email-to-account checkers** work by driving each site's registration or *forgot-password* flow.
  That is a request into a service's account flow for the subject's address: some
  sites email the address, and a "does not alert the target" claim is per site and per day. Treat it as `noise`-class
  and run it only when the operator approves it for that address, on an address the brief names.
- **GHunt and similar Google-account tools** need an authenticated Google session (cookies or OAuth). A session is
  an account the operator must provide; creating one here breaks the no-session rule
  (`references/attribution-and-opsec.md`). Epieos-class web services send the address to a third party: brief and
  operator decide.
- **Identity graphs** (OSINT Industries-class, paid) resolve an email, phone, username, name or wallet to linked
  accounts across many services. One query hands the identifier to a third party: brief and operator decide, and
  only identifiers the brief lists.
- Platform-specific lookups (a LinkedIn or Instagram search while logged in) are logged-in views: the persona
  decision (`references/people-and-social.md`).

## Code and secret search

- Public code search by organisation and domain (GitHub, GitLab, Sourcegraph-class indices): the platform's own
  search needs an account or the operator's token; use the operator's key or hand back the prerequisite.
- A repository cloned from a public host is a local file: scan it offline with `gitleaks` or `trufflehog`. Run
  `trufflehog` with `--no-verification`: its default verifies each secret by calling the issuing service, which is
  credential use (`cred-use`, denied on OSINT; `references/breach-credential-exposure.md`).
- A leaked secret is recorded as "type, location, commit, date" with the value in an evidence file only.

### Secrets in coding-agent files

**Assumption:** a secret scanner over the repositories finds what leaked. Coding agents keep files that get
committed by accident: `.claude/settings.local.json` records the commands a developer approved, inline credentials
included. **Signal:** developers who use coding agents; agent folders in a repository or its history. **Where:**
`.claude/settings.local.json` and `settings.json`, `.cursor/`, `.gemini/`, `.specstory/`, agent memory files; forks
and old commits, since deleting the file leaves them.

**Test** (a public or provided clone; code search for `path:.claude/settings.local.json org:<org>` with the
operator's token):

```bash
git log --all -p -- '*.claude/*' '*.cursor/*' '*.gemini/*' '*.specstory/*' |
  grep -E '^(commit |Date:|diff --git )|PGPASSWORD=|sshpass -p|mysql .* -p|(TOKEN|SECRET|API_KEY|PASSWORD)='
```

Run the scanners above too, but a password that is only a command argument often passes their rules
([study](https://thehackernews.com/2026/11/claude-codes-dont-ask-again-file.html)).
**Proof:** a secret with its file, commit and date. **Not it:** a placeholder, a `$VARIABLE` reference, a
permission pattern holding no value. **Siblings:** committed shell history, `.env`, build logs.

## Next steps

- Hosts, services or apps found → recorded as map facts and raised as `new-host` if interaction would be needed
  (`SKILL.md` Next steps).
- A claim the tool produced → grade it (`references/collection-cycle-and-grading.md`), then attribute it
  (`references/attribution-and-opsec.md`).
