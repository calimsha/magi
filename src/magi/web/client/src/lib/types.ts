// The models that several pages read from the API, with only the fields the client uses.
import type { EngRef } from './api'
import type { GroupedRow } from './grouped'

export type Sev = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'unrated'

export interface HandlerRow {
  scope_item: string
  status: string
  objective?: string | null
  stop_condition?: string | null
  last_summary?: string | null
  binding?: string | null
}

export interface Gate {
  handler: string
  kind: string
  ask?: string | null
  next_step: string // what names it in the ledger
  text?: string // its step as the operator reads it
  name?: string // the same in a few words
  asker?: 'planner' | 'worker' | 'run'
  status: string
  opening?: number
  ledger?: string | null
  covers?: Covered[] // what its decision covers and rests on
  /** `worth`: the leads "Recon complete" shows as worth a look, each as `lead settle` takes it, with why. */
  facts?: { worth?: Record<string, string> } | null
  ctx?: HandlerRow | null
  engagement?: EngRef & EngPair
  options?: GateOption[] | null // those an ask offers
  answers?: GateOption[] // what the operator may answer it with: the options, else `approve` and `deny`
  waits?: boolean // the gate policy leaves it to the operator
  answered?: string | null // the operator's decision that no pass has applied yet, in words
  holds_run?: boolean
}

/** One thing a gate's decision covers or rests on, worded by the server. */
export interface Covered {
  label: string
  value: string
}

/** An answer of a gate. */
export interface GateOption {
  id: string
  label: string
  effect: string // what picking it does
  status: 'approved' | 'denied' // what picking it records
  note?: boolean // it takes the operator's text
  plain?: boolean // its label says what picking it does
}

/** An engagement whose ledger cannot be read, so that its pending gates are not known. */
export interface UnreadableLedger extends EngRef {
  error: string
}

export type Json = string | number | boolean | null | Json[] | { [key: string]: Json }

/** How the value of an argument or a setting, or of a part of one, is given. */
export interface Control {
  name: string
  label: string // its name on a form
  help: string
  kind: 'bool' | 'int' | 'float' | 'str' | 'choice' | 'time' | 'file' | 'list' | 'map' | 'record'
  required: boolean
  choices: string[] // the known values, of a list's items or of a map's keys where it is one
  of: string[] // the kinds of thing it names, whose candidates the server lists
  free: boolean // it takes a value that is no candidate too
  none?: string // what the form says while there is no candidate
  then: string // the mark that parts a picked candidate from the text typed after it
  ordered: boolean
  long: boolean // free text, given in a text area
  secret: boolean
  // the bounds of a number's value, a text's length or a list's count
  min: number | null
  max: number | null
  above: number | null // a lower bound that the number itself may not be
  unit: string
  item: Control | null // each value of a list or a map
  fields: Control[] // of a record
}

export interface ArgSpec extends Control {
  positional: boolean
  default: unknown
  by: string // what alone gives it: `card` or `line`. A form asks for the others, `form` and ''.
}

export interface Availability {
  slug: string
  name: string
  label: string
  summary: string
  after: string // when it takes effect, read after "Takes effect"
  undo: string | null // what takes it back, null when nothing does, '' for an action that changes nothing
  on: Record<string, string> // each kind of thing it is offered on, with the argument that names the thing
  why_not?: string // why it does not take the thing the page shows, '' when it does
  available: boolean
  reason: string
  confirm: 'none' | 'confirm' | 'typed'
  max_confirm: string
  typed: string | null
  args: ArgSpec[]
  choices: Record<string, string[]>
}

export interface Ago {
  rel: string
  iso: string
}

/** An engagement's next step. */
export interface Next {
  label: string
  a: Availability
  then?: Availability // the Start that a Pod up leads to
}

/** An engagement's kind of work and its target owner, `?` where its ledger cannot be read. */
export interface EngPair {
  work: string
  owner: string
}

export interface EngagementLine extends EngPair, GroupedRow {
  type: string
  slug: string
  mode: string
  yours: number // the gates that wait for the operator
  co: string
  co_alive: boolean
  findings: Record<string, number>
  cost: number | null
  ceiling: number | null
  last: Ago | null
  error: string | null // why its ledger cannot be read
  next: Next
}

export interface SpendRole {
  role: string
  calls: number
  cost: number | null
  basis: 'invoiced' | 'equivalent' | 'list' | null
}

export interface SpendRow extends Omit<SpendRole, 'role'> {
  binding: string
  model: string | null
  served: string[]
  roles: SpendRole[]
}

/** Where a run stands. `starting`, `draining` and `closing` come from a live coordinator alone. */
export type RunPhase = 'starting' | 'working' | 'settling' | 'finishing' | 'draining' | 'closing'

/** An engagement goal. `record` is what the planner's own rests on; `met` tells who declared a result met, and by which achieved results. */
export interface EngagementGoal {
  id: string
  kind: 'result' | 'coverage'
  text: string
  rows: string[]
  by: 'planner' | 'operator' | 'work'
  record?: string
  standing: 'met' | 'unmet' | 'proposed' | 'withdrawn'
  met?: { by?: string; results: { row: string; facet: string }[]; note?: string; ts?: string }
}

export interface Status {
  mode: string
  co: { status?: string; alive: boolean; last_tick_ts?: string; started_ts?: string; phase?: RunPhase; phase_why?: string | null }
  pod: { status?: string; error?: string; desktop_url?: string | null; way_out?: string }
  phase: RunPhase
  primary: Next
  scope_in: string[]
  scope_out: string[]
  yours: number // the gates that wait for the operator
  unapplied: number // the operator's acts that no run has applied yet
  settings_at: number // the ledger position of the newest settings or scope record a run applied, 0 for none
  cost: number // what the run spent, which the ceiling limits
  console: number // what the turns that answer the operator spent, which it does not
  ceiling: number | null
  no_cost_calls: number
  by_model: SpendRow[]
  a: Record<string, Availability>
}

export interface Frame extends EngPair {
  type: string
  slug: string
  archived: boolean
  tabs: string[]
  subtabs: Record<string, Record<string, string>>
  status: Status | null
}

export interface LiveWorker {
  key: string
  target: string
  calls: number
  budget: number | null
  pct: number
  streak: number
  last_result?: string | null
  idle_s: number
  turn_s: number
  turn_no: number
  known: boolean
}

export interface Line {
  seq: number
  ts: string
  kind: string
  text: string
  target: string | null
}

export interface WorkerLine extends LiveWorker {
  row: string | null // the coverage row it works
  objective: string | null
  binding: string | null
}

/** What the Overview shows of the run. */
export interface RunView {
  pending: Gate[]
  workers: WorkerLine[]
  live: boolean
  notices: string[]
  co_status: string
  ended: string | null // why the last run ended, null while one is live or when it left no reason
  goals: EngagementGoal[]
  cleanup: number // the cleanup items still owed
  phase: RunPhase
  phase_why: string | null
  lines: Line[] // the last ones of the timeline, the newest last
  a: Record<string, Availability>
}
