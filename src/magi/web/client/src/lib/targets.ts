// What the Targets tab reads of the coverage rows, and the words and rules its views share.
import type { ChipText, ChipTone } from '@/components/ui/list'
import { PICK_TONE, type PickedEnd, type PickedHost } from './findings'
import { plural } from './format'
import type { Grouped, GroupedRow } from './grouped'
import type { Facet, RankRead, StartRead } from './plan'
import type { Availability, Gate, HandlerRow, Line, LiveWorker, Sev } from './types'
import { gateTitle, word } from './words'

export type Actions = Record<string, Availability>

/** What the rows of a target come to: those of a host and its leads, or those of a repository's audit surfaces. */
export interface Rollup {
  rows: number
  closed: number
  state: string
  verdict: string | null
  held: boolean
}

/** The picked host a row works, with the last scout sent there. */
export type TargetPick = PickedHost & { scout: { binding: string; said: string } | null }

/** A line of the list: a target, a row under one, or a picked host. */
export interface TargetLine extends GroupedRow {
  parent: string | null // the target it is a row of
  pick: Record<'leads' | 'met', Pick<PickedEnd, 'id' | 'name' | 'state'>[]> | null // of a picked host
  status: string
  verdict: string | null
  attempts: number
  cap: number
  started: boolean // a handler has worked it
  closed: { rows: number; closed: number } | null
  live: number // the workers on it and on its rows
  calls: { calls: number; budget: number | null } | null // the tool calls of the first of them
  stale: boolean
  marked: boolean // the stuck rule marked it
  gate: Pick<Gate, 'kind' | 'ask'> | null
  owes: number // the facets it owes
}

/** The lines of the list, with counts that no filter changes. */
export interface TargetsList extends Grouped<TargetLine> {
  targets: number
  covered: number
  held: number
  under: number // the rows under the targets
  picks: Record<string, number> // the leads of the picked hosts and what was met there, by state
  sorts: Record<string, string>
  states: string[]
  live_handlers: number
  a: Actions
}

export interface TrackRef {
  si: string
  name: string
  status: string
  attempts: number
  cov: { state: string; verdict: string | null }
}

export interface TargetSession {
  binding: string | null
  session_id: string | null
  status: string
  context_used?: number | null
  context_size?: number | null
  note?: string | null
}

export interface TargetX {
  si: string
  name: string // what a list calls it
  cov: { state: string; verdict: string | null; review?: string | null; note?: string | null }
  attempts: number
  held: boolean
  hold: Gate | null
  marked: string | null // why the stuck rule marked it
  prioritised: boolean
  cap: number
  fcap: number
  handler:
    | (HandlerRow & { next_objective?: string | null; session_id?: string | null; last_handback_ts?: string | null })
    | null
  spawns: number
  resumes: number
  rank_why: string | null
  gate: Gate | null
  session: TargetSession | null
  session_label: string | null
  session_stale: boolean
  workers: LiveWorker[]
  vhosts: string[]
  steers: string[]
  parent: string | null
  rollup: Rollup | null
  tracks: TrackRef[]
  tracks_live: number
  pick: TargetPick | null
}

/** A line of a target's history. `routine` is set on a line of housekeeping. */
export type CardLine = Line & { routine?: string | null }

export interface TargetDetail {
  host: string | null // null for a host the map does not hold
  type: string
  slug: string
  x: TargetX
  co: { alive: boolean; status?: string; awaiting?: string[] }
  a: Actions
  card: {
    status: string
    sentence: string
    gates: Gate[]
    last_gate: Gate | null
    lines: CardLine[]
    history: CardLine[]
  }
  standing: GateStanding[]
  decisions: RowDecision[] // the newest ones, newest first
  attempts: { ts: string; facet: string; outcome: string; note: string | null }[]
  facets: Facet[] // the ranked ones first, then the others by state
  rank: RankRead | null
  starts: StartRead[] // the newest ones, newest first
  findings: { id: string; title: string; severity: Sev; review: string; scope_item: string | null }[]
}

/** A gate that is pending, or decided and not yet delivered to a session. */
export interface GateStanding {
  handler: string
  step: string
  kind: string | null
  ask: string | null
  said: string // how it stands, in words
  waits: string // what it waits for
}

/** A gate decision on the row. */
export interface RowDecision {
  at: number // its ledger position
  step: string | null
  status: string | null
  choice: string | null
  actor: string | null
  delivered: string | null // the worker whose session was told it
  /** The opening it decided, which a command that turns it round names. Null for a decision that a later one replaced.
   * */
  opening: number | null
}

export const encodeSi = (si: string) => si.split('/').map(encodeURIComponent).join('/')

export const targetPath = (eng: { type: string; slug: string }, si?: string) =>
  `/e/${eng.type}/${eng.slug}/targets${si ? `/${encodeSi(si)}` : ''}`

const STATE_TONE: Record<string, ChipTone> = { working: 'ok', waiting: 'you', held: 'you', stuck: 'bad', account: 'warn', deferred: 'warn' }
const DOT: Partial<Record<ChipTone, string>> = { ok: 'bg-ok', warn: 'bg-warn', bad: 'bg-bad', you: 'bg-primary', muted: 'bg-muted-foreground' }

/** A row's status as a chip. The accent colour marks what the operator has to act on. */
export const statusChip = (status: string): ChipText => ({ text: word('row-status', status), tone: STATE_TONE[status] ?? 'muted' })

/** How many are in each state, the most first. */
const byState = (states: string[]): [string, number][] =>
  Object.entries(states.reduce<Record<string, number>>((n, s) => ({ ...n, [s]: (n[s] ?? 0) + 1 }), {})).sort((a, b) => b[1] - a[1])

/** How a line stands: a target's status, or the states of a picked host's leads, those that still wait first. */
function standing(l: TargetLine): ChipText[] {
  if (!l.pick) return [statusChip(l.status)]
  const chips = byState([...l.pick.leads, ...l.pick.met].map((p) => p.state)).map(([state, n]) => ({
    text: `${word('pick', state)}${n > 1 ? ` ×${n}` : ''}`,
    tone: PICK_TONE[state] ?? ('muted' as const),
  }))
  return (['warn', 'ok', 'muted'] as const).flatMap((tone) => chips.filter((c) => c.tone === tone))
}

export const targetDot = (l: TargetLine) => ({
  dot: DOT[standing(l)[0]?.tone ?? 'muted'] ?? 'bg-muted-foreground',
  says: standing(l)
    .map((c) => c.text)
    .join(', '),
})

export const targetChips = (l: TargetLine): ChipText[] => [
  ...standing(l),
  ...(l.gate && !l.pick && l.status !== 'held' ? [{ text: gateTitle(l.gate), tone: 'you' as const }] : []),
  ...(l.stale ? [{ text: 'Stale session', tone: 'warn' as const }] : []),
  ...(l.marked ? [{ text: 'Marked stuck', tone: 'bad' as const }] : []),
  ...(l.live > (l.status === 'working' ? 1 : 0) ? [{ text: `${l.live} at work`, tone: 'ok' as const }] : []),
  ...(l.owes && !l.pick ? [{ text: `Owes ${l.owes}`, tone: 'muted' as const }] : []),
]

/** What stands beside a line's name: the leads of a picked host, else the row's figures. */
export const targetFigures = (l: TargetLine): string =>
  l.pick
    ? [
        `${l.pick.leads.length > 1 ? `${plural(l.pick.leads.length, 'lead')}: ` : ''}${l.pick.leads.map((p) => `${p.id} ${p.name}`).join(', ')}`,
        l.pick.met.length ? `${l.pick.met.length} met there` : '',
      ]
        .filter(Boolean)
        .join(' · ')
    : [
        l.closed ? `${l.closed.closed} of ${l.closed.rows} rows closed` : '',
        !l.closed || l.started ? `${l.attempts} of ${l.cap} tries` : '',
        l.verdict ? word('verdict', l.verdict) : '',
        l.calls ? `${l.calls.calls} of ${l.calls.budget ?? '∞'} tool calls` : '',
      ]
        .filter(Boolean)
        .join(' · ')
