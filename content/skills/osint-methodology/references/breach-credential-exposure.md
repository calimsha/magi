# Breach Data & Credential Exposure

The question is never "are these credentials valid?" (validating is active interaction) but "what is the subject's
*exposure*, and what would a hostile party hold?"

## Sources, passive by construction

| Source class | What it gives | Notes |
|---|---|---|
| Breach-corpus aggregation APIs (HIBP-class) | per-address breach appearances: breach names and data classes, not passwords | HIBP's account lookups (breached account, pastes) need the operator's API key (`hibp-api-key` header, paid subscription), stealer-log lookups more than that (below): if none is provisioned, hand back that prerequisite rather than substituting scraping or another source class. Pwned Passwords is a separate k-anonymity range API (SHA-1 prefix, no key) for password exposure, not for accounts. One passive query per address; the *name* of the breach carries the exposure story |
| Paste sites / dumps indexed publicly | raw credential material, often with context | the dump itself is the evidence file; the dossier cites it |
| Public code search (GitHub/GitLab search) | committed secrets in the subject's org's repos | search by org and by domain — API tokens, SMTP creds, keys committed historically |
| Config-file dumps in public buckets | credentials in the wild | bucket enumeration that touches the *subject's* storage is active; public copies/indices are not |
| Combo lists / stealer-log indices (when lawfully accessible per ROE) | the hostile party's actual inventory | source legality and the ROE decide; default is: not without explicit authorization |
| Commercial breach-search services (DeHashed, LeakCheck, Intelligence X-class) | per-address and per-domain records with data classes, sometimes the password fields | a third-party service that holds the data: needs the operator's key and a brief that names the class; the hit goes in the evidence file with the service, query and date, and the password field never reaches prose. Coverage and record age differ per service: grade B for "present", C for "absent" |
| Ransomware leak sites, Telegram channels, dark-web forums and marketplaces | what a hostile party actually holds or offers: victim listings, stolen archives, stealer-log dumps | never browsed from this pod. An operator who wants this class supplies the material or a vetted vendor's report; the dossier cites the report as source and its grade. Downloading a stolen archive is itself handling of stolen personal data: the brief's lawful basis decides |
| Public paste and "breach forum" indices | reposts of older dumps, mostly | one dump appears under many names: de-duplicate by the original breach, and date the exposure by the original, not the repost |

A source class not named in the engagement brief is a stop-and-surface, not an improvisation
opportunity (`rules/core.md` §5).

## Infostealer logs

**Assumption:** a subject's exposure is the breaches its services suffered. An infostealer takes what one infected
machine holds (saved passwords and cookies, with the sites they belong to), so an account can be exposed while no
service it uses was breached. **Signal:** a breach entry flagged `IsStealerLog`, work sign-ins from unmanaged
machines, an organisation whose staff sign in to many SaaS sites.

**Test**, one query per authorised identifier, with source, query and date recorded:

- [HIBP](https://haveibeenpwned.com/API/v3): `GET /api/v3/stealerLogsByEmail/{email}`,
  `…/stealerLogsByWebsiteDomain/{domain}`, `…/stealerLogsByEmailDomain/{domain}`. They need a Pro subscription and
  the domain verified in HIBP's domain dashboard, which takes the domain owner's action: ask the operator. The
  domain calls have a much lower rate limit.
- Free infostealer indices (Hudson Rock's free tools) take an email, username or domain. The identifier goes to
  that third party, so the brief names the source class first.

**Proof:** the identifier appeared in stealer data, as of the source's date. **Not it:** a Pwned Passwords range
hit (a password seen somewhere, no account); a working credential, which is never tried.

## Documenting exposure, not usability

The line you hand back is what the dossier is written from, and its shape is fixed:

> The address `evidence/corp-breaches.md#jdoe-corp` appears in breaches B1, B2 (dates), B3 —
> one credential-reuse pair (B2/B3 same plaintext pattern) is evidenced in
> `evidence/b23-reuse.txt`. Exposure rating: High — a hostile party holding B2+B3 material
> would attempt the pattern against the subject's SSO on any engagement after B3's date.

Rules that follow from it:

- **The credential value never enters the dossier, a note, a fact, or a hand-back** — only the
  class of the material and, outside the dossier, the `evidence/<file>` reference
  (`rules/core.md` §8). The dossier names the breach, its date and the source that lists it.
  The value lives in the evidence file, in the pod.
- **No validation attempts**: not against the subject's login page, not against a third-party service where the
  same email has an account (it can lock an account that is not yours: a `noise`/`state-change` item).
  "Suspected valid" is the strongest statement, and only with a stated basis (reuse pattern, dump recency,
  password policy).
- **Rate the exposure, not the credential.** A 2016 dump of a forum the subject left in 2015
  is Low; the same address in a 2024 stealer index is Critical-exposure. The date and the
  target class are the rating inputs.

## Working the corpora

- Key by every identifier from the triage set — email addresses, usernames, phone-format
  variants. One corpus pass per identifier, results appended to one evidence file per source
  (never per query).
- Record per hit: source, breach date (as claimed by the source — the corpus is not ground
  truth), data classes in the breach (passwords? security questions? MFA seeds?), and the
  reuse linkage to other hits. These go to `record_map` as facts only in aggregate form
  ("N breach appearances, earliest YYYY, latest YYYY, classes: password×2, secret×1").
- Secret-material hygiene in evidence files: keep credentials in dedicated files under
  `/workspace/evidence/`, not mixed into notes, so close-out cleanup and the secret audit
  know exactly what the sensitive set is.

## Chain-forward (for the hand-back only)

Where exposure plausibly leads — "the B2 pattern is the subject's known `First!2020` format;
any engagement with the subject's SSO should treat credential-stuffing as the first candidate
vector" — is judgment, not a fact: it goes in the hand-back's `notes` with the evidence pointer, not
into a `record_map` fact.

## What this is not

- Not account-takeover preparation: no credential testing, no reset-flow reconnaissance, no
  session-token work. Those live on work that contacts its targets (a pentest, a bug bounty) under
  their gates, with `web-auth` as the technique skill.
- Not a data-broker scrape: if the ROE names aggregator APIs, use the named ones; the
  legality and the subject's rights (GDPR-class erasure rights, data-protection terms) are
  the operator's call, surfaced in `needs_operator` if a source looks out of bounds.
