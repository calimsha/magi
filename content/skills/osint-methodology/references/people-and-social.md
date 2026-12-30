# People & Social Surface

Where the subject presents themselves, to whom, and what that discloses. Everything here reads public or
lawfully-accessible material.

## Profiles and platforms

- **Platform census**: for each identifier from the triage set, the public-profile check via
  username/email aggregation (`references/subject-footprinting.md` identity table). The
  census result — which platforms, with what visibility settings — is the first dossier row
  of this branch.
- **Public-content reading**: posts, bios, follower/following counts, employment history,
  mutuals. Read-only views of public pages via the platform's own web presence. Everything
  observed is recorded with the observation date.
- **Employment and role history**: LinkedIn public view, conference bios, paper/post
  authorship, job postings (current role + team). Employment change dates build the timeline
  that infrastructure facts (cert issuance dates, domain registrations) hang off of.
- **Archived material**: public web archives (Wayback-class) for deleted-but-archived
  profiles and pages — often the only source for a handle change or an old employer.

## Image-derived intel

Public photos are legitimate material; read them systematically:

- **Reverse image search**: identity confirmation, other accounts using the same image,
  stock-photo tells (an avatar that is a stock image or someone else entirely is an
  identity-theft/disinformation signal worth its own dossier row).
- **Background disclosure**: photos geotagged or background-identifiable (landmarks, badges,
  building numbers, screen contents, whiteboards). The dossier documents what a hostile
  party could learn. The location method and the manipulation checks are `references/geolocation-and-imagery.md`.
- **Metadata**: EXIF on files the *subject published publicly* is public material; strip
  your own tooling's metadata when archiving evidence so the evidence files don't leak your
  pod's environment. Do not extract EXIF by fetching images from the subject's own
  infrastructure — use the public copies (archives, mirrors, third-party posts).

## People search & aggregators

- Public-records indices (where lawful and named in the ROE): court indexes, property
  records, business registrations. These are state-maintained public sources; their use and
  the dossier's retention of the material is an ROE question answered before collection.
- Data-broker sites are *sources about* the subject, not subject infrastructure — but the
  engagement brief names which source classes are authorized; an unlisted broker is a
  stop-and-surface.
- Cross-check people-search results against primary sources: brokers serialize and
  concatenate stale data; a broker claim contradicted by the registry or the archive is
  recorded as the broker's error, not the subject's fact.

## The interaction line (hard stop)

| Technique | Verdict |
|---|---|
| Reading a public profile while logged out | passive |
| Following / friending / connecting from any account to unlock visibility | **`active-interaction` — raises the gate; never done on the spot** |
| Messaging the subject or their contacts from any persona | same, and it is also deception of a non-consenting human — operator authorization for *this kind of work* does not extend to it by default |
| Viewing a private profile through a mutual's account | same as messaging: subject-directed interaction through a proxy |
| Joining a group/community the subject is in, to read gated content | operator call — platform ToS plus subject-tippoff risk; surface it in `needs_operator`, do not join first |
| Viewing from your real operator identity | OPSEC failure — see `references/attribution-and-opsec.md` |

The persona question (sock accounts) is an
authorization + OPSEC decision the operator makes per engagement (`gate_request` /
`needs_operator`), not a default the handler applies. When the operator provisions an account for the run, it is
the operator's account under the operator's rules, and what it may do is read-only collection of material the
subject published; following, friending, messaging and joining stay behind the interaction line above whatever
the account is. A worker never registers one, never reuses it across engagements, and records every use (platform,
date, what was viewed) in the evidence header.

## Recording

Every social fact carries: platform, identifier observed, observation date, visibility state
(public / archived-deleted / gated), and confidence. Aggregate counts (`record_map`) when the
individual items are low-value; the dossier holds the itemization. Photos and profile
snapshots are evidence files under `/workspace/evidence/`, cited by path in your hand-back.

## Next steps

- Social surface collected and recorded → `references/attribution-and-opsec.md` to grade each
  link's confidence and provenance before anything is attributed to the subject.
- Handle or email that surfaced new exposure candidates → `references/breach-credential-exposure.md`.
