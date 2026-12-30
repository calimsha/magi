# Attribution, OPSEC & Collection Discipline

## Attribution: linking evidence to identity

Every dossier claim chains back to identifiers. State the chain:

| Confidence | Standard |
|---|---|
| Confirmed | two independent links (e.g., email↔employer domain, handle↔photo), or a primary source (the subject's own published bio) |
| Likely | one strong link with no contradiction (breach corpus keyed by a corporate address pattern) |
| Unresolved | competing candidates — record *both*, do not pick |

- Common-name subjects need the two-link rule before any fact is attributed; a single
  platform handle is not attribution.
- Temporal validity: people change handles, employers, and domains. A fact from 2019 is
  "the subject used X until at least YYYY" — the dossier's timeline is built from dated
  evidence (registration dates, post dates, breach dates), not from when *you* found it.
- Contradictory evidence is recorded, not resolved by preference. A contradiction the
  synthesis cannot resolve is dossier content and a
  `needs_operator` item if it gates the collection plan.

## OPSEC: collection that doesn't tip anyone

Collection must not tip off the subject, their organization or third parties:

- **Source-first choice**: prefer archives, registries, and indices over live platforms;
  prefer a cached third-party copy over the subject's own publication point.
- **Query pacing and breadth**: space unusual queries (a burst of account-recovery lookups is a support ticket at
  that service) and stop when a source is not yielding.
- **No session creation on subject-adjacent services**: no signups, no logins, no API keys
  issued under any identity the operator didn't hand you. Tools that require an authenticated
  key to a platform are surfaced in the hand-back ("this source needs the operator's own key")
  rather than worked around with a fresh account.
- **Egress hygiene**: calls carry the pod's network identity; a source that refuses datacenter ranges is a source
  problem to report, never a reason to route through the subject's infrastructure or an unauthorized proxy.
- **Tool metadata**: evidence copies of public material keep the source's bytes; your own
  artifacts (notes, digests) get no metadata that names your tooling or environment.

## Provenance and evidence standards

- Every claim you hand back has a pointer: `evidence/<file>` (the raw material), the source
  name, the retrieval date, the method and the source/item grade (`references/collection-cycle-and-grading.md`).
  A claim without a pointer does not go in. The dossier prints the source, the date, the grade and the method;
  the file pointer stays with the operator.
- Evidence files are organized by source, one file per source per collection day; queries
  that return nothing still append a dated "no hits" line (absence with a timestamp is
  evidence — see `SKILL.md` triage step 4).
- Record the *tool and version* per collection step in the evidence header so the finding can be reproduced
  (corpus results depend on the API's coverage that date).

## Legal and privacy boundaries

- Data-protection regimes (GDPR-class) attach to living-person data regardless of its
  public origin: the engagement brief defines the lawful basis and the retention period;
  the handler's job is to not exceed it — collect the minimum that answers the brief's
  questions, and delete nothing unilaterally either (retention is the operator's call).
- Special categories (health, religion, political, union, sexual-life, biometric data)
  are out of bounds unless the brief explicitly includes them; incidental exposure of
  special-category material is recorded as *the fact that it is exposed* (that is the
  security finding) without itemizing the material itself.
- Third-party data swept up with the subject's (family members, coworkers in photos):
  recorded as existence ("N third parties appear, M identifiable"), not as profiled
  individuals — they are not the subject.

## Severity: rating exposure

The dossier rates each exposure by what a hostile party could do with the *public/leaked*
material, on the engagement's own scale:

| Rating | Shape |
|---|---|
| Critical | live credential material indexed in recent corpora; exposed infrastructure control secrets; material enabling impersonation of the subject to their own staff |
| High | breach reuse patterns plausibly current; identity links enabling targeted phishing with convincing pretext; stealer-log-era material |
| Medium | stale breaches, since-rotated; disused assets still indexed; personal details enabling doxxing-grade aggregation |
| Low | historical/archived material, superseded handles, common-knowledge facts the exposure adds nothing to |

The rating is assigned per dossier section and defended by one sentence naming the hostile
party's action it prices.

## Next steps

- Claims graded and severity-rated → hand back with the evidence pointers; the reporter assembles
  the dossier from the ledger and your hand-back, so the dossier file is not yours to write.
- A contradiction or source gap that decides the collection plan → `needs_operator` (above).
