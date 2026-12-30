// The planner's work as the pages read it, and its words: the facets, their rulings and rank, the standing orders, the
// steers and the starts of stages. GLOSSARY.md defines the terms.
import type { ChipTone } from '@/components/ui/list'
import type { Named } from './assistant'
import { capital } from './format'
import type { Availability } from './types'
import { valueWords, word } from './words'

export type FacetState = 'open' | 'waiting' | 'closed' | 'ruled-out' | 'dormant'
export type FacetOrigin = 'content' | 'census' | 'session' | 'planner' | 'operator'
export type FacetCounts = Partial<Record<FacetState, number>>

export interface Ruling {
  by: 'planner' | 'operator'
  how: 'rule-out' | 'product' | 'accept' | 'refuse' | 'reopen'
  why?: string // in what way the facet does not apply
  reason?: string
  // of a ruling on the facet's whole product, the row and the facet it was given on
  row?: string
  facet?: string
}

export interface Facet {
  id: string
  name: string
  state: FacetState
  origin: FacetOrigin
  by: string | null
  closer: 'fact' | 'record' | 'attempt' // what closes it
  closes: Record<string, unknown> | null
  subject: { per: string; key: string; label: string } | null
  attempts: number
  pursued: boolean // a queued or running stage names it
  rank: number | null // its place in the planner's rank, from 1
  declared: { id: string; title: string; phase: string } | null
  claim?: string
  site?: string
  answer?: { value: string | string[]; evidence: string; by: string; ts: string }
  said?: { why: string; reason: string; by: string } // why its handler says that it does not apply, until a ruling
  ruling?: Ruling
  refused?: string
  waits?: string // what a step waits for that the run's depth does not let start
}

export interface RankRead {
  ids: string[]
  reason: string
  by: 'planner'
  ts: string
}

export interface OrderRead {
  id: string
  by: 'operator' | 'planner'
  text: string
  status: 'active' | 'withdrawn'
  rows: string[]
  source: string | null
  ts: string
  lifted: string | null // when it was withdrawn
}

export type SteerStanding = 'waiting' | 'carried' | 'delivered' | 'lapsed'

export interface SteerRead {
  n: number
  row: string
  by: string
  text: string
  ts: string | null
  interrupt: boolean
  for_stage: number | null
  standing: SteerStanding
}

export interface SteersRead {
  counts: Partial<Record<SteerStanding, number>>
  shown: SteerRead[]
}

/** The start that a session of the live run works on. */
export interface RunningStart {
  producer?: string | null
  why?: string | null // why its session is fresh or resumed
  read?: string | null // what the planner's reading came to
  cause?: string | null // why its stage went on, for a start that begins none
}

/** A start of a target's stage, whose shared fields are those of `RunningStart`. */
export interface StartRead {
  seq: number
  ts: string | null
  producer: string | null
  why: string | null
  read: string | null
  cause: string | null
  resume: boolean
  begins: boolean
  facets: string[]
  objective: string
}

/** A decision of the planner's in a line. */
export interface DecisionRow {
  seq: number
  ts: string
  did: string
  row: string // the target it is on, '' for one on several or on the whole run
  target: string
  why: string // the start of the reason the planner wrote, '' where it gave none
  says: Named[] // what it holds, whole
}

/** What a decision's line says: the reason the planner wrote, else what the decision holds. */
export function decisionWords(r: DecisionRow): string {
  const [first] = r.says
  if (r.why || !first) return r.why || 'What stood before goes on'
  const held = [first.value].flat().map((v) => valueWords(first.name, v)).join(', ')
  return first.name === 'accept' ? capital(`${held}: ${word('ruling', 'accept')}`) : `${word('directive-argument', first.name)}: ${held}`
}

export interface DecisionsRead {
  rows: DecisionRow[]
  more: boolean
  groups: string[] // the filters
  new: number // how many since the position asked, a hundred at most
}

export interface PlanRead {
  tally: { facets: number; rows: number; state: FacetCounts; origin: Partial<Record<FacetOrigin, number>> }
  rank: (RankRead & { names: Record<string, string> }) | null // `names`: facet id to name
  owing: { si: string; counts: FacetCounts; owing: string[] }[] // the rows that owe facets, with the ids of those
  orders: OrderRead[]
  steers: SteersRead
  directs: Record<string, boolean> // the directives that the settings let the planner's session give
  awaiting: string[] // the rows the last pass held for the planner's reading
  starts: Record<string, RunningStart>
  a: Record<string, Availability>
}

/** The facet states in the order a list names them. */
export const FACET_STATES: FacetState[] = ['open', 'waiting', 'dormant', 'ruled-out', 'closed']

export const FACET_TONE: Record<FacetState, ChipTone> = { open: 'you', waiting: 'warn', closed: 'ok', 'ruled-out': 'muted', dormant: 'muted' }

export function countsWords(c: FacetCounts | undefined, between = ' · '): string {
  return FACET_STATES.filter((s) => c?.[s]).map((s) => `${c?.[s]} ${word('facet-state', s)}`).join(between)
}

export function openedWords(f: Facet): string {
  const origin = word('facet-origin', f.origin)
  if (f.origin === 'content') return f.declared ? `checklist step ${f.declared.id}` : origin
  if (f.origin === 'census') return `${origin}, on ${f.by ?? 'its row'}`
  return `${origin} ${f.claim ? 'lead' : 'name'}${f.origin === 'session' && f.by ? ` on ${f.by}` : ''}`
}

/** A ruling in words, such as `ruled out by the planner (barred): reason`. */
export function rulingWords(r: Ruling): string {
  const who = r.by === 'operator' ? 'you' : 'the planner'
  const on = r.row ? ` on ${r.row} (${r.facet})` : ''
  return `${word('ruling', r.how)}${on} by ${who}${r.why ? ` (${r.why})` : ''}${r.reason ? `: ${r.reason}` : ''}`
}

export function closerWords(f: Facet, cap?: number): string {
  const tries = f.closer === 'attempt' ? ` · ${f.attempts}${cap ? ` of ${cap}` : ''} ${f.attempts === 1 ? 'try' : 'tries'}` : ''
  return `${word('closer', f.closer)}${tries}`
}

/** A start in a line, such as `its stage goes on · a gate of it was decided · the same session goes on`. */
export function startWords(s: RunningStart): string {
  const parts = [
    s.producer ? word('producer', s.producer) : 'a start with no producer recorded',
    s.cause ? word('start-cause', s.cause) : null,
    s.why ? word('start-why', s.why) : null,
    s.read ? word('stage-read', s.read) : null,
  ]
  return parts.filter(Boolean).join(' · ')
}

/** An order's author and what it names, such as `the planner's, on 10.0.0.5 (from FT-7)`. */
export function orderWords(o: OrderRead): string {
  const on = o.rows.length ? `on ${o.rows.join(', ')}` : 'on the engagement'
  return `${o.by === 'planner' ? "the planner's" : 'yours'}, ${on}${o.source ? ` (from ${o.source})` : ''}`
}

export function steerCounts(c: SteersRead['counts'], between = ' · '): string {
  return (['waiting', 'carried', 'delivered', 'lapsed'] as SteerStanding[])
    .filter((s) => c[s])
    .map((s) => `${c[s]} ${word('steer', s)}`)
    .join(between)
}
