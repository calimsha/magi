# Reading a Program Page and Its Scope

Scope: the program's published text, where it reaches you in this harness, and which line of it decides what.
Ranking what to test inside it is `references/impact-first-prioritisation.md`.

## Where the program's text reaches you

- **The rules-of-engagement block** binds like scope (`rules/core.md` §1): excluded targets (`scope.out`),
  prohibited and allowed techniques, rate limit, window and the provided credentials (the test accounts the
  program supplies). The reviewer's and the reporter's block add how the program rates and what it knows already,
  the reporter's the ineligible finding classes.
- **The standing orders** hold the program's other terms of conduct and what it says of a host. Both are a snapshot of
  what the operator wrote or pasted from the program page: a term they do not state is one you do not have.
- **The program page is not a target.** Never open a `scope` gate for the platform's host to read a policy: an
  approved `scope` gate becomes a `scope.in` entry. A term you lack is asked for as `rules/core.md`
  §10 says.
- Where two terms disagree, the stricter holds until the operator says otherwise, and the
  hand-back names the conflict (`rules/core.md` §10).

## The scope table

- **Wildcards.** `*.example.com` covers the program's own subdomains. It does not cover a subtree the table
  excludes (`*.staging.example.com`), and a name that resolves to a vendor's service (a hosted help desk, a
  status page, a marketing CMS) belongs to the vendor: record it (`record_map`), do not test it. The harness
  decides by `scope.in`: a name the table covers that it does not list is a `scope` gate.
- **Asset types** (web application, API, mobile app, executable, source repository, hardware, smart contract,
  other): a type you cannot test here is named in the hand-back, not improvised.
- **Tiers and caps.** The same flaw pays differently by tier, and a severity cap clips the score whatever the flaw.
  Both are ranking inputs; the report names the asset exactly as its row does.
- **Rows that do not pay.** An asset marked disclosure-only or ineligible for bounty is worked after the paying
  ones, if at all.
- **Environments.** Production, staging, a sandbox, a test tenant: the table says which may be tested and with
  what (seeded tenants, test payment cards).
- **Third parties.** An identity provider, a payment processor, a CDN is out of scope unless a row lists it.
  Your asset's misuse of one is in scope; the third party's own service is not.

## Exclusions

Three kinds, read apart:

- **Assets** the table excludes: `scope.out`, never contacted (`rules/core.md` §1).
- **Techniques** the program bans: the block's prohibited list. The usual set: denial of service and volumetric
  load, social engineering of staff or users, physical access, automated scanning past the stated rate, access
  to another user's data beyond the proof, persistence, credentials found elsewhere. A technique a standing order
  bans is banned as well.
- **Classes** the program does not pay for: `roe.ineligible`, which reaches the reporter
  (`references/ineligible-classes.md`). A class's wording is the rule: "self-XSS" and "XSS that needs the victim
  to paste code" are different exclusions, and a class excluded "unless it enables account takeover" is no
  exclusion for the case that does. Wording the brief spells out stays attached to its class.

## Rate, window and accounts

The rate limit is shared by every worker and is the program's published ceiling (`rules/core.md` §1); an
automation ban turns a scanner into a policy violation even when the finding is real. Test accounts are the
ones the program provides or one you register yourself (a `state-change` gate), recorded with `record_cred`
`test_account: true` and `fixture: "fx-N"`; a real user's account and data are never test material.

## Safe harbour and disclosure

Safe harbour covers good-faith testing inside the rules: an excluded asset, banned technique or data beyond the
proof leaves it. Disclosure terms bind what happens to a report; the reports are confidential files and the
operator applies the terms at submission.

## Reward table and severity scale

The reward table, by severity and tier, tells where effort pays. The severity scale the program names (CVSS 3.1 or
4.0, Bugcrowd's VRT, its own table) is the scale the platform rating follows (`references/cvss-mapping.md`). Read
the minimum paying severity, duplicate rule, chain rule and known-issues list before ranking.

## Staleness

The index states the policy date or version the brief carries.

## Next steps

- Rank what to test inside the scope → `references/impact-first-prioritisation.md`
- Map the surface inside it → `skill_ref('web-recon', 'attack-surface-mapping')`
- A known-issues list or resolved reports in the brief → `references/duplicate-avoidance.md`
- Exclusion wording at report time → `references/ineligible-classes.md`
