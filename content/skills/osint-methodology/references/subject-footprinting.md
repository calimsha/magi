# Subject Footprinting — Identity Resolution & Infrastructure

Scope/ROE and passive-only discipline: see `osint-methodology`. Every source here is third-party
or public; nothing queries the subject's own systems. Verify tools before use
(`command -v <tool>`), and record each fact with its source and method (`record_map`).

## Identity resolution

Goal: turn one identifier into the full set. Work both directions.

| Input | Pivot to | Method |
|---|---|---|
| Full name | usernames, handles | username generators + platform checks (see below) |
| Email | accounts on that email | breach-corpus keying (`references/breach-credential-exposure.md`), account-recovery flows of *third-party* services only |
| Username | other platforms | name-matching across sites (the same handle rarely survives to an unrelated platform by accident) |
| Domain | owner identity/org | WHOIS/RDAP (where privacy-proxied, the registrar dates and the org behind privacy services), certificate subject/SAN, DNS contact records |
| Photo | identity/context | reverse image search — the photo is public source material; the person behind a matching result is not contacted |

**Username enumeration across platforms.** Check a candidate handle against a username-lookup tool's site list
rather than site by site: one passive action per platform, and the *pattern* of platforms is identity signal
(gaming + dev + same handle beats one random hit). `sherlock`- and `maigret`-class checkers are the pattern;
confirm what is installed. An email→account mapper (`holehe`-class) drives each site's registration or
forgot-password flow for the subject's address, so it is not a passive read (`references/search-and-index-tools.md`,
Username and account tools). An *aggregator* that queries a public profile page is passive; a tool that submits a
login form to test credentials is **active** (it can lock a third party's account; against the subject's
infrastructure it is the `active-interaction` gate). Read what the tool does before running it.

## Infrastructure footprint

For an organization subject (or a person's self-hosted presence), build the asset picture from
public registries only:

- **DNS**: delegations, MX (hosting provider identity), TXT (verification tokens name third-party
  services — every `google-site-verification`, `MS=`, `atlassian-domain-verification` records is a
  named SaaS dependency), SPF/DMARC (which service is authorized to send as the domain).
- **Certificates**: CT logs are a historical asset inventory — every SAN ever issued for the
  domain, including decommissioned and internal-named hosts (`certstream`/crt.sh-class
  lookups). Subdomains harvested from CT are map facts, not targets to touch here.
- **ASN/IP space**: BGP looking glasses, RIR records (ARIN/RIPE), reverse DNS of owned ranges,
  published netblocks. This is the *ownership* picture: ranges the org controls vs leases.
- **Hosting identity**: headers/Wappalyzer-style fingerprints are read from public scan
  archives or the certificate record — not by fetching the subject's site, which is the
  subject's infrastructure (`active-interaction` if done live).
- **Corporate registries**: filings, trademark registers, open company data — org structure,
  subsidiaries, key people (feeds `references/people-and-social.md`); the register classes and their grade are
  `references/search-and-index-tools.md`.

Record every asset as a host fact (`record_map(hosts=[{"host": ...}])` with `source` "ct-log" /
"rdap" / "bgp" and the method named), so a later engagement (a client web test whose scope the operator extends)
starts from this inventory.

## Email enumeration

- Pattern derivation: `{first}.{last}@`, `{flast}@`, `{first}{last}@`, `{first}@` — test
  against *third-party* validators (an SMTP RCPT probe against the **subject's own** mail server
  is active; a syntactic pattern match against a breach corpus is passive).
- Cross-company pattern: once one corporate address is confirmed from a corpus or a public
  record (press release, conference bio, job posting), the pattern generalizes to the whole
  org for the time window it was valid.
- Job postings and conference programs give role, team, and sometimes email prefix
  conventions — public documents, high signal.

## Anti-patterns

- Do not enrich with data-broker APIs of unknown legality — the engagement brief names the
  authorized source classes; a source outside them is a stop-and-surface, not a shortcut.
- Do not "just check" the subject's own site for a technology fingerprint — record the need
  in the hand-back; the operator decides whether an `active-interaction` gate is ever raised.
- A common-name collision is the biggest dossier-accuracy risk: same name, different person.
  Two independent identity links (email + employer, handle + photo) before a fact is recorded
  as *the subject's*; one link is recorded as unconfirmed with both candidates named.

## Next steps

- Identity set fixed (two independent links per fact) → `references/breach-credential-exposure.md`
  for exposure of its emails and handles, then `references/people-and-social.md` for the people
  and handles it names.
- Organization registry filings and key people found → `references/people-and-social.md`.
