# Collection Cycle and Source Grading

Scope: how an OSINT run is planned, worked and judged before anything reaches the dossier. The confidence labels
(`references/attribution-and-opsec.md`) say how well a *fact about the subject* is linked; the grade here says how
far the *source and item* can be trusted. Both go on a claim.

## The cycle, as this skill runs it

1. **Requirements.** Turn the brief into numbered questions the dossier must answer ("which domains does the
   organisation own?", "which staff addresses leak in breach corpora?"). A collection step that answers no
   numbered question is dropped. The identifier set (`SKILL.md` triage step 1) is the first requirement.
2. **Plan.** For each question, name the source classes that can answer it (registries, scan indices, archives,
   breach aggregators, social platforms, public documents), which of them the brief authorises, and the order:
   archives and registries before live platforms (`references/attribution-and-opsec.md`). A class the brief does not
   name is a `needs_operator` item.
3. **Collect.** One evidence file per source per day, each query's tool, version and date in its header, empty
   results written as dated "no hits" lines.
4. **Process.** Normalise to the identifiers: dates in UTC, names and handles spelled as observed, one row per
   claim with its evidence pointer. Drop duplicates by the *original* source: three sites copying one registry
   entry are one source.
5. **Analyse.** Grade, link (two independent links per attribution), find contradictions, and write what is
   unknown. The synthesis is judgment: it goes in the hand-back and dossier, never the ledger.
6. **Disseminate.** The hand-back carries each claim with its pointer, grade and confidence; the reporter writes
   the dossier from it. New questions raised by the analysis restart the cycle at step 1 with the operator's
   allocation, never by widening collection on the spot.

Completion: every numbered requirement is answered, answered "no evidence found" with the sources searched and
their dates, or listed as blocked with its missing prerequisite.

## Grading a source and an item

Grade the two axes separately, as the Admiralty system does (source reliability A to F, information credibility
1 to 6; summary: https://www.sans.org/blog/enhance-your-cyber-threat-intelligence-with-the-admiralty-system):

| Source reliability | Meaning here |
|---|---|
| A reliable | An authoritative registry or the subject's own signed publication, with a history of accuracy |
| B usually reliable | A maintained index or archive that mirrors primary data (RIR, CT log, a scan index with a dated snapshot) |
| C fairly reliable | A source right some of the time: a reputable aggregator, a news report |
| D not usually reliable | A source that has been wrong: a people-search broker, an unmaintained list |
| E unreliable | A source known to mislead: an anonymous dump with no provenance, a scraper that concatenates records |
| F cannot be judged | A new source, or none to judge it by |

| Information credibility | Meaning here |
|---|---|
| 1 confirmed | Confirmed by an independent source |
| 2 probably true | Consistent with other information, not independently confirmed |
| 3 possibly true | Reasonable, not corroborated |
| 4 doubtful | Not logical, or contradicted in part |
| 5 improbable | Contradicted by better information |
| 6 cannot be judged | No basis to judge |

Rules for using them:

- A is not a claim about the item: an A source can carry a 3 item (a registry entry from 2016) and a D source a 1
  item (a broker line a registry confirms). Write both: `B2`, `D1`.
- Credibility 1 needs a second source that does not derive from the first. Two scraper sites quoting one dump are
  one source, still `x3`.
- Reliability belongs to the *source and date*, not the tool: a scan index is B for what it saw on its snapshot date
  and says nothing about today.
- An AI-generated summary, a translated page or an OCR of an image is a derived item: grade the original and note
  the derivation in the evidence header.
- A grade below C or 3 is recorded and labelled, never silently dropped (negative and weak results are facts), and
  never feeds an attribution link on its own.

How the grade meets the existing labels: *Confirmed* attribution needs two independent links each at credibility 2
or better; *Likely* is one link at 2 or better with no contradiction; anything resting on a 3 or lower link is
*Unresolved* with both candidates named.

## Recording

Each claim in the hand-back: the claim, its pointer (`evidence/<file>`), source name and date, method, grade
(`B2`), confidence label. The dossier prints source, date, grade and confidence; the pointer stays with the operator.

## Next steps

- Plan names a scan index, registry or search tool → `references/search-and-index-tools.md`
- Plan names an email, a document, a phone number or a photo → `references/message-document-phone-analysis.md`,
  `references/geolocation-and-imagery.md`
- Claims graded → `references/attribution-and-opsec.md` for attribution and the exposure rating
