---
name: osint-methodology
description: "Subject-centric OSINT covers passive identity and infrastructure footprinting, breach exposure, attribution and collection OPSEC. Subject-centric open-source intelligence for authorized OSINT engagements — a requirements-to-dossier collection cycle with Admiralty source grading, passive footprinting of people and organizations (identity resolution, domain/ASN/infrastructure mapping, scan indices such as Shodan, Censys and FOFA, corporate registries, email and username enumeration), email-header, document-metadata and phone-number analysis, image geolocation, breach-data and credential-exposure assessment (documented as evidence of exposure, never as usable credentials), social-network and people-search tradecraft, and attribution/OPSEC-aware collection that keeps every source passive and the subject unaware. Use when the kind of work is osint and the coverage unit is a subject (person, alias, or organization). Web-application reconnaissance of a site is `web-recon`, not this skill."
cwe: []
---

# OSINT Methodology — Passive Subject Intelligence

This skill runs on work that contacts nothing (the `osint` kind): the subject's own infrastructure is **not** contacted
(`active-interaction` gate, denied in supervised mode by default); every technique reads public or third-party
sources. The deliverable is a dossier the reporter assembles at close-out from the ledger, your hand-back and the
cited evidence files: subject profile, footprint, people, exposures, and attribution/OPSEC notes on each method's
tip-off risk.

Two hard rules, both from `rules/core.md`:

1. **No interaction with the subject or their infrastructure.** No logging into their services with leaked
   credentials, no following/friending from a sock account to see a private profile, no verifying a credential
   against the subject's own login page. Credential validity is *assessed*, never *confirmed*
   (`references/breach-credential-exposure.md`).
2. **Loot never leaves the pod, and control-plane text carries references.** Recovered credential material goes to
   `/workspace/evidence/` files even with the secret gate off; your hand-back cites `evidence/<file>` pointers,
   and the dossier, which the client reads, names the source and capture date instead.

## Collection model

```
subject name / alias / domain
   ├─ identity resolution ──── who is this? (accounts, emails, usernames, handles)
   ├─ infrastructure ───────── what do they run? (domains, DNS, ASN, certs, hosting)
   ├─ exposure ─────────────── what has leaked? (breach corpora, pastes, repos, configs)
   ├─ social surface ───────── what do they say/show? (profiles, employment, photos)
   └─ synthesis ────────────── what links these? (attribution, timeline, confidence)
```

Each branch records facts as it learns them (`record_map` facts with source and method); the
synthesis is judgment that goes in the hand-back and the dossier, never the ledger.

## Using the references

| Area | Reference |
|---|---|
| Identity resolution, domain/DNS/ASN/certificate footprint, email enumeration | `references/subject-footprinting.md` |
| Breach-data corpora, infostealer logs, pastes, leaked configs and repo secrets — exposure, not usability | `references/breach-credential-exposure.md` |
| Social networks, people search, employment history, image-derived intel | `references/people-and-social.md` |
| Attribution discipline, OPSEC-aware collection, provenance, legal/privacy boundaries | `references/attribution-and-opsec.md` |
| Requirements and collection plan, the Admiralty A–F / 1–6 source and item grade, recording a graded claim | `references/collection-cycle-and-grading.md` |
| Scan indices (Shodan, Censys, FOFA), reverse-WHOIS and shared-infrastructure pivots, passive DNS/archives, corporate registries, username/email/code-search tools and the line each crosses; open it too when the subject's developers use coding agents (secrets in agent files) | `references/search-and-index-tools.md` |
| An email message's headers, a public document's metadata, a phone number | `references/message-document-phone-analysis.md` |
| Placing a photo or video in space and time; image manipulation and provenance checks | `references/geolocation-and-imagery.md` |

## Triage order

1. Write the **requirements** (numbered questions) and the collection plan
   (`references/collection-cycle-and-grading.md`), then fix the **identifier set** from the rules of engagement and the standing orders: every known
   name, alias, email, handle, and domain for the subject.
2. **Infrastructure before people** when the subject is an organization: the domain/cert/ASN
   picture disambiguates individuals with common names before you ever touch people search.
3. Work one reference at a time, in the order above; `record_map` facts per branch as they land.
4. Negative results are facts: "no breach-corpus hit for this address" is dossier content
   (absence of exposure), not a wasted query.

## Next steps

Infrastructure that reveals a *web application* the subject operates is recorded (`record_map`) and raised as
`new-host` / `active-interaction` if interaction would be needed; it is not yours to test under this skill. Cloud
identity material routes to `cloud-methodology` on a different kind of work. Hand back collected and attributed
material with its `evidence/<file>` pointers for the reporter's dossier; the exposure severity scale is in
`references/attribution-and-opsec.md`.
