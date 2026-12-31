// What the Findings tab reads, with the words, tones and routes its views share.
import type { EngRef } from './api'
import type { Grouped, GroupedRow } from './grouped'
import type { Availability, Sev } from './types'
import type { ChipText, ChipTone } from '@/components/ui/list'
import { word } from './words'

export interface Proof {
  kind: string
  ref: string
  marker: string
  digest: string
  before?: string // the control: a job, or an exchange where the proof is one
}

/** Another way in to an occurrence of a finding, with a proof of its own, numbered under it (`F-7.2.e1`). */
export interface EntryPoint {
  id: string
  draft?: string
  artifact?: string
  path?: string
  severity: Sev
  status: 'pending' | 'holds' | 'detached'
  scope_item?: string
  proof?: Proof
  proof_state?: string
  proof_grade?: ProofGrade | null
  observed?: string
  promoted?: boolean
}

/** An occurrence of a finding's root cause at another place, numbered under the finding (`F-7.2`). */
export interface Instance {
  id: string
  draft?: string
  artifact?: string
  path?: string
  severity: Sev
  status: 'pending' | 'holds' | 'detached'
  scope_item?: string
  proof?: Proof
  proof_state?: string
  proof_grade?: ProofGrade | null
  observed?: string
  promoted?: boolean
  entry_points?: EntryPoint[]
}

/** Who handed a lead over in this run. */
export interface LeadBy {
  row: string
  session: string
  for_class: string // the class of flaw it was recorded for
  saw: string
  source?: string // the ledger's record that the planner took it from
  picked?: boolean
}

export interface Finding {
  id: string
  title: string
  severity: Sev
  review: string
  reviewer?: string
  confirmer?: string
  confirmation?: 'confirmed' | 'lowered'
  status: string
  scope_item: string
  affected?: string
  note?: string
  promoted?: boolean
  draft?: string
  artifact?: string
  container_artifact?: string
  revise_rounds?: number
  proof?: Proof
  proof_state?: string
  proof_grade?: ProofGrade | null
  demonstrated?: boolean
  observed?: string
  root_cause?: string
  preconditions?: string[]
  instances?: Instance[] // one page of them
  entry_points?: EntryPoint[]
  lead_from?: string // the engagement and the finding that a lead came from, as `<type>/<slug> <finding id>`
  lead_by?: LeadBy // who handed the lead over
}

/** A lead of a host the operator picked, or something its scout ended there that no lead named. */
export interface PickedEnd {
  id: string
  name: string
  title: string
  site: string | null
  saw: string | null
  state: string
  why: string
  record: string | null // the finding or the dead end that says how it stands
}

/** A host the operator picked for a scout. It is no target. */
export interface PickedHost {
  host: string
  si: string // its row
  leads: PickedEnd[]
  met: PickedEnd[] // what the scout ended there that no lead named
}

export interface FindingLine extends GroupedRow {
  severity: Sev
  review: string
  proof_state?: string | null
  proof_grade?: ProofGrade | null
  demonstrated: boolean
  also: number // its instances, the detached ones aside
}

export interface LeadLine extends GroupedRow {
  state: string // how it stands, '' while nobody settled it
  met: boolean // it is no lead, but something the scout of a picked host ended there
  by: string | null // the record that says how it stands, or the row that owes it
}

export interface DeadEndLine extends GroupedRow {
  state: string
  generalizes: boolean
}

/** The findings by severity, with how many each review verdict has. */
export interface FindingsList extends Grouped<FindingLine> {
  status: Record<string, number> // under the search
  reviews: Record<string, number> // of all of them
  demonstrated: number // the accepted ones that are demonstrated
}

export interface LeadRead {
  lead:
    | (LeadLine & {
        group: string
        title: string | null
        why: string
        row: string | null // the target that owes it, or the row its scout works
        record: string | null
        lead_by: LeadBy | null
        lead_from: string | null
        severity: string | null
        root_cause: string | null
        fix_site: string | null
        preconditions: string[] | null
      })
    | null
  a: Record<string, Availability>
}

export interface DeadEndRead {
  dead_end:
    | (DeadEndLine & {
        named: string[] // the leads and facets it answers
        unless: { text: string; wait: string; detail: string | null }[] // the conditions that would lift it, each with what it waits for
        met: number | null // the number of the condition that a record meets
        objective: string
        failure_signature: string
        why: string | null
        kind: string | null
        severity: string | null
        met_by: string | null
        refuted_by: string | null
        lifted_by: string | null
        created_by: string | null
      })
    | null
  a: Record<string, Availability>
}

/** The review verdicts the status chips offer. */
export const STATUS_CHIPS = ['pending', 'accept', 'revise', 'reject'].map((value) => ({ value, text: word('review-chip', value) }))

export interface Review {
  artifact: string
  round: number
  verdict: string
  note?: string | null
  author?: string | null
  reviewer?: string | null
  ts?: string
}

/** A document of the deliverable set, which the operator reads as a report page. */
export interface ReportDoc {
  name: string
  host: boolean // it is promoted to the engagement directory
  draft: boolean // the set expects it now, so the pod may hold a draft of it
  finding: Finding | null
  review: Review | null
}

export interface ReportsTab {
  docs: ReportDoc[]
  appendix: Finding[]
  shape: string | null
  per_finding: { min_severity: string; platform: string } | null
  reviews: Review[]
  renders: { name: string }[] // the other versions of the report, which `renders/` holds
  a: Record<string, Availability>
  pod_reason: string | null
}

export interface FindingDetail {
  f: Finding
  instances: { page: number; pages: number; size: number; total: number; of: number; q: string } // the page `f` holds
  html: string | null
  source: string
  missing: string
  refs: string[]
  proves: string[] // the leads it proves
  draft_reason: string | null
  a: Record<string, Availability>
}

export interface DocDetail {
  name: string
  html: string | null
  source: string
  error: string
  draft: boolean
  draft_reason: string | null
  review: Review | null
  finding: Finding | null
}

/** Another version of the report. */
export interface RenderDetail {
  name: string
  html: string // sanitised by the server
}

/** The order of the severity sections. A finding with no known severity is `unrated`. */
export const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info', 'unrated'] as const

export const sevOf = (s: string | undefined | null): (typeof SEV_ORDER)[number] =>
  (SEV_ORDER as readonly string[]).includes(s ?? '') ? (s as (typeof SEV_ORDER)[number]) : 'unrated'

/** The class names are written whole, since Tailwind finds them by reading the source. */
export const SEV_BAR: Record<string, string> = {
  critical: 'bg-sev-critical',
  high: 'bg-sev-high',
  medium: 'bg-sev-medium',
  low: 'bg-sev-low',
  info: 'bg-sev-info',
  unrated: 'bg-faint',
}

export const SEV_CHIP: Record<string, string> = {
  critical: 'border-sev-critical/50 bg-sev-critical/15',
  high: 'border-sev-high/50 bg-sev-high/15',
  medium: 'border-sev-medium/50 bg-sev-medium/15',
  low: 'border-sev-low/50 bg-sev-low/15',
  info: 'border-sev-info/50 bg-sev-info/15',
  unrated: 'border-border bg-muted',
}

/** What a checked proof shows: the endpoint answered, it took the request, or the flaw had its effect. */
export type ProofGrade = 'reached' | 'accepted' | 'effect'

export function gradeBadge(f: Pick<Finding, 'review' | 'proof_grade' | 'demonstrated'>): { text: string; tone: 'ok' | 'warn' | 'muted' } {
  if (!f.proof_grade) return { text: 'No checked proof', tone: f.review === 'accept' ? 'warn' : 'muted' }
  return { text: word('grade', f.proof_grade), tone: f.demonstrated ? 'ok' : 'muted' }
}

const REVIEW_TONE: Record<string, 'ok' | 'warn' | 'bad'> = { accept: 'ok', revise: 'warn', reject: 'bad', lead: 'warn' }

/** A review's verdict on a finding or a report page, `unreviewed` without one. */
export const reviewWord = (v: string | undefined | null): { text: string; tone: 'ok' | 'warn' | 'bad' | 'muted' } => ({
  text: word('review', v || 'unreviewed'),
  tone: REVIEW_TONE[v ?? ''] ?? 'muted',
})

/** What the second review of a finding came to, such as `confirmed by <binding>`, '' when it had none. */
export function confirmationWord(f: Pick<Finding, 'confirmation' | 'confirmer'>): string {
  if (!f.confirmation) return ''
  return f.confirmer ? `${f.confirmation} by ${f.confirmer}` : f.confirmation
}

export const PICK_TONE: Record<string, 'ok' | 'warn' | 'muted'> = {
  running: 'ok',
  holds: 'ok',
  review: 'warn',
  back: 'warn',
  client: 'warn',
  depth: 'warn',
  scope: 'warn',
  block: 'warn',
  left: 'warn',
  unproven: 'warn',
}

/** What the harness found where a proof points. `checked` says that the output holds the marker, never that the claim
 * is true. */
export const proofWord = (state: string | undefined | null) => (state ? word('proof-state', state) : null)

/** The entry points of a finding or an instance that a review holds or has not judged yet. */
export const entriesOf = (rec: { entry_points?: EntryPoint[] }): EntryPoint[] =>
  (rec.entry_points ?? []).filter((e) => e.status !== 'detached')

const page = (eng: EngRef, part: string, id: string) =>
  `/e/${eng.type}/${eng.slug}/findings${part}/${id.split('/').map(encodeURIComponent).join('/')}`

/** The route of a finding, by its own id or that of an instance or an entry point of it. */
export const findingPath = (eng: EngRef, id: string) => page(eng, '', id)
export const leadPath = (eng: EngRef, id: string) => page(eng, '/leads', id)
export const deadEndPath = (eng: EngRef, id: string) => page(eng, '/dead-ends', id)

/** The route of the finding or the dead end with this id, null for any other name. */
export const recordPath = (eng: EngRef, id: string) =>
  id.startsWith('DE-') ? deadEndPath(eng, id) : id.startsWith('F-') ? findingPath(eng, id) : null

/** The route of a report page, whose name may hold slashes. */
export const docPath = (eng: EngRef, name: string, draft = false) => `${page(eng, '/report', name)}${draft ? '?draft=1' : ''}`
/** What starts the name of another version of the report. */
export const CUTS = 'renders/'
/** The debrief stands among the report pages and is none. */
export const DEBRIEF = 'debrief'

/** The name of the report page at the pod path `artifact`. */
export const artifactName = (artifact: string) => artifact.replace(/^\/workspace\//, '')

export function docParts(name: string): { dir: string; file: string } {
  const at = name.lastIndexOf('/')
  return { dir: at < 0 ? '' : name.slice(0, at + 1), file: name.slice(at + 1) }
}

/** How a report page stands: by its latest review, else by whether it is written yet. */
export function docState(d: ReportDoc): { text: string; tone: 'ok' | 'warn' | 'bad' | 'muted' } {
  if (d.review) {
    const w = reviewWord(d.review.verdict)
    return { text: `${w.text.toLowerCase()}${d.review.verdict === 'accept' ? ' in' : ','} round ${d.review.round}`, tone: w.tone }
  }
  return d.host ? { text: 'promoted', tone: 'muted' } : { text: d.draft ? 'draft' : 'not yet', tone: 'muted' }
}

// ---- the lines' chips and dots

export const findingChips = (f: FindingLine): ChipText[] => [
  { text: f.review ? word('review-chip', f.review) : reviewWord(null).text, tone: reviewWord(f.review).tone },
  ...(f.proof_state === 'claimed' ? [{ text: 'Marker not found', tone: 'warn' as const }] : [gradeBadge(f)]),
  ...(f.also ? [{ text: `+${f.also}`, tone: 'muted' as const }] : []),
]

export const leadChips = (l: LeadLine): ChipText[] => [
  ...(l.state ? [{ text: word('pick', l.state), tone: PICK_TONE[l.state] ?? ('muted' as const) }] : []),
  ...(l.met ? [{ text: 'Met there', tone: 'muted' as const }] : l.by ? [{ text: l.state ? l.by : `${l.by} owes it`, tone: 'muted' as const }] : []),
]

const DEAD_END_TONE: Record<string, ChipTone> = { conditional: 'warn', met: 'ok', refuted: 'ok', lifted: 'ok' }
export const deadEndChips = (d: DeadEndLine): ChipText[] => [
  { text: word('dead-end', d.state), tone: DEAD_END_TONE[d.state] ?? 'muted' },
  ...(d.generalizes ? [{ text: 'Holds everywhere', tone: 'warn' as const }] : []),
]

/** The dot of each group of leads and dead ends. The accent colour marks what the operator has to settle. */
export const GROUP_DOT: Record<string, string> = {
  settle: 'bg-primary',
  owed: 'bg-warn',
  scout: 'bg-ok',
  client: 'bg-warn',
  held: 'bg-ok',
  conditional: 'bg-warn',
}
