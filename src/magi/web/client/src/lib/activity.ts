// What the API serves of the Activity and Intel tabs, with only the fields the views use.
import { computed } from 'vue'
import { useRoute, type LocationQueryValue } from 'vue-router'
import type { ChipTone, Segment } from '@/components/ui/list'
import { num, plural, stamp } from './format'
import type { Grouped } from './grouped'
import type { ServerPage } from './paging'
import type { RunningStart } from './plan'
import type { Availability } from './types'
import { word } from './words'

// ---- sub-views

/** The tab's sub-views in the server's order (`SUBTABS` of `web/tabs`). The first is the default. */
export const ACTIVITY_SUBS: Segment[] = [
  { key: 'live', label: 'Live' },
  { key: 'files', label: 'Jobs & files' },
  { key: 'web', label: 'Web' },
  { key: 'events', label: 'Events' },
]

export const INTEL_SUBS: Segment[] = [
  { key: 'chain', label: 'Chain' },
  { key: 'creds', label: 'Credentials' },
  { key: 'access', label: 'Access' },
  { key: 'artifacts', label: 'Artifacts' },
  { key: 'ops', label: 'Operations' },
  { key: 'notes', label: 'Notes' },
  { key: 'components', label: 'Components' },
]

function one(v: LocationQueryValue | LocationQueryValue[] | undefined): string {
  return (Array.isArray(v) ? v[0] : v) ?? ''
}

/** The sub-views the engagement offers, all until `offered` is known, and the one `?sub=` names, else the first. */
export function useSubTab(all: Segment[], offered: () => string[] | undefined) {
  const route = useRoute()
  const subs = computed(() => {
    const keys = offered()
    return keys ? all.filter((s) => keys.includes(s.key)) : all
  })
  const sub = computed(() => {
    const asked = one(route.query.sub)
    return subs.value.find((s) => s.key === asked)?.key ?? subs.value[0]?.key ?? ''
  })
  return { subs, sub }
}

// ---- Activity › Live

/** One record of coordinator.log with its display fields. */
export interface LogLine {
  kind: string
  ts?: string
  worker?: string
  hm: string // its time of day
  who: string
  k: string // the glyph of its kind
  cls: string // its kind, with ` error` added when it reports one
  body: string
  fold: boolean // the body starts folded under `summary`
  summary: string
  merge: string // its kind when consecutive ones of a worker make a single line, else ''
}

/** What the log's stream begins with. */
export interface LogTail {
  lines: LogLine[]
  workers: string[] // those the end of the log names
}

export interface Coordinator {
  status: string
  alive: boolean
  pid?: number | null
  host?: string | null
  started_ts?: string | null
  last_tick_ts?: string | null
  age_s?: number | null
  workers?: string[]
  inflight?: Record<string, number>
  spawns_this_run?: number
  resumes_this_run?: number
  max_spawns?: number | null
  planner?: string | null
  cooled?: string[]
  runners_down?: { runner: string; since: string; down_s: number; bindings: string[]; error?: string }[]
  /** The rows the last pass held for the planner's reading. */
  awaiting?: string[]
  starts?: Record<string, RunningStart>
  managed?: { pid?: number | null; exit_code: number | null }
}

export interface CoordinatorModel {
  co: Coordinator
  out_tail: string | null
}

export interface SessionRow {
  worker_id: string
  role: string
  binding: string
  status: string
  scope_item?: string | null
  context_used?: number | null
  context_size?: number | null
  turns?: number | null
  note?: string | null
  limiter?: string | null
  /** The status as shown, and whether it is stale: `working` with no live coordinator. */
  label: [string, boolean]
}

export interface RunMetrics {
  spawns_total: number
  spawns_per_target: number | null
  resumes_total: number
  stages_per_target: number | null
  handbacks: number
  fallbacks: number
  escalations: number
  sessions_retired: number
  tokens_fresh: number
  tokens_cache_read: number
  tokens_cache_write: number
  tokens_out: number
  tokens_thought: number
  calls_without_cost: number
}

export interface SessionsModel {
  rows: SessionRow[] // the latest ones
  metrics: RunMetrics // over all of them
}

export function metricsLine(m: RunMetrics): string {
  return [
    `${plural(m.spawns_total, 'fresh session')}`,
    plural(m.resumes_total, 'resume'),
    plural(m.handbacks, 'hand-back'),
    plural(m.fallbacks, 'fallback'),
    plural(m.escalations, 'escalation'),
    `${m.sessions_retired} retired`,
  ].join(' · ')
}

export function tokenLines(m: RunMetrics): { label: string; value: string }[] {
  const out = [
    { label: 'Fresh sessions per target', value: num(m.spawns_per_target) },
    { label: 'Stages per target', value: num(m.stages_per_target) },
    { label: 'Tokens in (fresh)', value: num(m.tokens_fresh) },
    { label: 'Tokens read from cache', value: num(m.tokens_cache_read) },
    { label: 'Tokens written to cache', value: num(m.tokens_cache_write) },
    { label: 'Tokens out', value: num(m.tokens_out) },
    { label: 'Tokens of thought', value: num(m.tokens_thought) },
  ]
  if (m.calls_without_cost) out.push({ label: 'Calls without a cost', value: num(m.calls_without_cost) })
  return out
}

// ---- Activity › Jobs & files

/** A page of a list. `error` says why it could not be read. */
export type Paged<T> = ServerPage<T> & { error?: string }

export interface JobRow {
  job_id: string
  status: string
  exit_code: number | null
  label: string
}

export interface TranscriptRow {
  ts: string
  worker_id: string
  tool: string
  summary: string
  path?: string | null
  exit_code: number | null
  duration_ms: number
}

/** A window of a pod file, the lines `first` to `last` of `total`. A read that failed has an `error` and no text. */
export interface FileModel {
  path: string
  tail: boolean
  text: string | null
  error: string | null
  first: number | null
  last: number | null
  total: number | null
  pod_down: string | null // why, when the read failed because the pod is not running
  a: Record<string, Availability> // then the command that starts it
}

/** A job's command file opens at its top, any other file at its end. */
export const defaultTail = (path: string) => !path.endsWith('.sh')

export const jobFiles = (id: string) => ({
  out: `/workspace/jobs/${id}.out`,
  err: `/workspace/jobs/${id}.err`,
  sh: `/workspace/jobs/${id}.sh`,
})

/** Whether `path` is the output of a call that ran in the side container. */
export const ranApart = (path: string | null | undefined) => /^\/workspace\/taken\/(?:jobs|transcripts)\//.test(path ?? '')

/** The id of the job whose file `path` is, '' for any other file. */
export const jobOf = (path: string) => /^\/workspace\/jobs\/([^/]+)\.(?:out|err|sh)$/.exec(path)?.[1] ?? ''

// ---- Activity › Web

/** A line of the pod's web history: a request, or a session the gateway passed on unopened (`splice`). */
export interface WebLine {
  id: string
  at: string
  ms: number
  how: string
  method: string // '' for a `splice`, whose status says nothing either
  address: string
  to: string
  status: number
  type: string
  sent: number
  got: number
  verdict: string
  reason: string
  jobs: { id: string; command: string }[] // the jobs at work when it went out, one of which sent it
}

/** Since when the gateway keeps the contents of what it opens. */
export interface WebStanding {
  since: string
  missed: number // the requests since then whose contents are missing
  first: string // when the first of those was
  last: string
}

export interface WebModel {
  rows: WebLine[]
  more: string | false // the `before` of the next page
  recorded: boolean // a gateway wrote for this engagement at some time
  standing: WebStanding | null // null while names and sizes alone are kept
  back_to: string | null // how far back a read reached that stopped before its page was full
  error: string | null
}

/** A request or an answer as text. */
export interface WebMessage {
  head: string // its first line and its headers
  body: string // the part of it that is shown
  note: string // what is said of the rest
}

/** An exchange. `error` says why its contents cannot be shown. */
export interface ExchangeModel {
  line: WebLine | null // null once the log no longer holds it
  asked: WebMessage | null
  answer: WebMessage | null
  ended: string | null
  error: string | null
}

export function webStanding(m: Pick<WebModel, 'recorded' | 'standing'>): string {
  if (!m.recorded) return "No gateway stands before this engagement's pod, so nothing recorded what it asked of the web."
  const s = m.standing
  if (!s) return 'Names and sizes only: the gateway opens no HTTPS but that of hosts with forbidden paths, and keeps no contents.'
  if (!s.missed) return `Full history since ${stamp(s.since)}.`
  return `History since ${stamp(s.since)}, incomplete from ${stamp(s.first)} to ${stamp(s.last)}: ${plural(s.missed, 'request')} without contents.`
}

// ---- Activity › Events

export interface EventRow {
  seq: number
  ts: string
  kind: string
  actor: string
  scope_item: string | null
  summary: string // its fields, cut short
}
export interface EventRead extends EventRow {
  payload: string // JSON
}

// ---- Intel

export type IntelCounts = {
  components: number
  artifacts: number
  creds: number
  access: number
  ops: number
  /** Given to the Notes view alone. */
  notes?: number
}

/** What the model of every Intel sub-view holds. */
export interface IntelBase {
  sub: string
  reads?: string[] | null // what the change stream names when the model may have changed
  counts: IntelCounts
}

export interface Fact {
  what: string
  value: string
  method?: string | null
  confidence?: string | null
  /** Who recorded a host's fact: the pipelines whose runs did, else `session`. */
  by?: string[]
}

export interface FactGroup {
  what: string
  facts: Fact[]
}

export interface Entrypoint {
  name: string
  ref: string
  auth?: string | null
  notes?: string | null
}

export interface Component {
  path: string
  language?: string | null
  kind?: string | null
  tags: string[]
  entrypoints: Entrypoint[]
  facts: Fact[]
  fact_groups: FactGroup[]
}

/** A component as a line, with counts in place of its entry points and facts. */
export interface ComponentLine {
  path: string
  language: string | null
  kind: string | null
  entrypoints: number
  facts: number
}

export interface ComponentsModel extends IntelBase {
  components: ServerPage<ComponentLine>
}

/** An artifact: bulk tool output kept whole in the engagement directory. */
export interface ArtifactRow {
  hash: string
  kind: string
  name: string
  covers: string[]
  size: number
  count: number
  rules: number // the version of its kind's selection rules last applied to it
  latest: number | null // the version in force, null for a kind this build does not know and cannot query
  recorded: string | null // when it was recorded or last selected again
  source: string
}

export interface ArtifactEntry {
  host: string
  at: string // where in the artifact it stands, such as `line 12`
  text: string
}

/** A page of an artifact query, held to what a worker may read of it. */
export interface ArtifactResults {
  page: number
  size: number
  rows: ArtifactEntry[]
  more: boolean
  withheld: number // the entries dropped because their host is outside the scope
  total: number | null // null until a read reaches the artifact's end
  error: string | null // why the artifact could not be read
}

export interface ArtifactSelected {
  artifact: ArtifactRow
  q: { host: string; text: string; regex: boolean }
  results: ArtifactResults | null // null when its file was purged
}

export interface ArtifactsPage extends Grouped<ArtifactRow> {
  purged: boolean // the files went with a purge of the evidence
  selected: ArtifactSelected | null
}

export interface ArtifactsModel extends IntelBase {
  artifacts: ArtifactsPage
}

/** The severities, worst first (`SEVERITIES` of `state/models.py`). */
export const CHAIN_SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const

/** The strip of a host's node that counts its findings. */
export interface ChainBadge {
  total: number
  text: string
  sev: { k: string; n: number; dx: number }[] // the severities present, `dx` from the start of the text
  w: number
}

/** A node of the chain as the server laid it out, in the graph's own units. */
export interface ChainNode {
  id: string // `<kind>:<name>`
  kind: string // `entry`, `host`, `cred` or `finding`
  label: string // the text, cut for the drawing
  label2: string // the second line of an entry's text
  text: string
  aliases: string[] // the other spellings of the same state
  sub: string
  cls: string // a finding's severity
  w: number
  h: number
  x: number
  y: number
  rx: number
  tx: number
  ty: number
  ty2: number
  badge?: ChainBadge
  by?: number // the baseline of the badge's text
}

export interface ChainEdge {
  from: string
  to: string
  label: string
  dashed: boolean
  cls: string // `cg-confirmed`, `cg-failed` or empty
  sev: string | null // the severity of the finding that makes the link
  lx?: number
  ly?: number
  path: string
}

export interface ChainFindings {
  total: number
  counts: Record<string, number> // by severity
  shown: string[] // the severities whose findings are drawn as leaves of their hosts
  off_path: number // the findings on hosts the attack path does not touch
}

/** A host that holds findings, '' for the findings that name no host. */
export interface FindingHost {
  host: string
  counts: Record<string, number> // by severity
  worst: string // the title of its worst finding
}

/** One link of a path. */
export interface PathHop {
  finding: string | null // the finding that makes it
  sev: string | null
  status: string | null
  via: string // the technique
  credential: string | null // a reference
}

/** A way from a start to a goal: its node ids in order, and the link between each two. */
export interface ChainPath {
  nodes: string[]
  hops: PathHop[]
}

/** A state no link leaves, or one of the most reached states when the chain has no such state. */
export interface ChainGoal {
  node: string
  starts: number // how many starts reach it
  total: number // the paths found into it
  capped: boolean // the search stopped early, so there may be more
  paths: ChainPath[] // the first of them
}

/** A node on a path, which the graph may not draw. */
export interface PathLabel {
  kind: string
  text: string
  aliases: string[]
}

export interface ChainPaths {
  goals: ChainGoal[]
  more: number // the goals the server left out
  depth: number // the most links a path has
  limit: number // the most paths kept per goal
}

/** What the graph was asked to draw, and how many nodes it left out. */
export interface ChainScope {
  min_severity: string | null
  limit: number // the most nodes drawn
  limit_max: number // the most the operator can ask for
  hops: number // the links drawn on either side of the focus
  hidden: { severity: number; cap: number; kinds: Record<string, number> } // `kinds`: those the cap left out, by kind
}

/** A node that a search found, to focus on. */
export interface ChainMatch {
  id: string
  kind: string
  text: string
  aliases: string[]
  sub: string
}

export interface Chain {
  linked: boolean // the ledger holds a link to draw
  nodes: ChainNode[]
  edges: ChainEdge[]
  width: number
  height: number
  findings: ChainFindings
  paths: ChainPaths
  labels: Record<string, PathLabel> // every node on a listed path
  focus: string | null // the node whose neighbourhood alone is drawn, null for the whole chain
  nodes_total: number // the nodes of the whole chain, with the findings drawn as leaves
  scope: ChainScope
}

/** A link of the chain as recorded. */
export interface HopLine extends PathHop {
  id: string // its place in the ledger's list of links
  from: string
  to: string
}

export interface ChainModel extends IntelBase {
  chain: Chain
  hops: number // the links the ledger holds
  hosts: ServerPage<FindingHost> | null // the hosts with a finding, while there is no link to draw
}

/** What stands for an account at a place, or by one credential. */
export interface Right {
  host: string
  service: string // the one it stands on alone, '' where it stands on the host
  right: string
  claimed: boolean // a session says more than a tool showed
  shown: string // the right a tool showed, '' for none
  refused: { service: string; last: string } | null // the login that put it in doubt; `last` '' where its time is not known
}

/** What a page adds to a right: that a session claims it, beside what a tool showed, and that a refusal puts it in doubt. */
export const rightMarks = (r: Right): string[] => [
  ...(r.claimed ? [`${word('right-mark', 'claimed')}${r.shown ? `; a tool showed: ${word('login-answer', r.shown)}` : ''}`] : []),
  ...(r.refused ? [`${word('right-mark', 'doubt')}: refused, ${r.refused.service}${r.refused.last ? ` ${stamp(r.refused.last).slice(5, 16)}` : ''}`] : []),
]

export const rightWords = (r: Right): string =>
  [`${word('login-answer', r.right)}: ${r.host}${r.service ? ` ${r.service} alone` : ''}`, ...rightMarks(r)].join(', ')

export interface Cred {
  id: string
  cred: string // its reference, or that it is withheld
  type: string
  username?: string | null
  found_on: string
  holds: { total: number; rights: Right[] } // the rights that stand by it, the first of them
  suspected_on: string[]
  status: string // whether its use is approved
  used_by?: string[] | null
  last_used?: string | null
  retired: boolean // a session of an account that has changed hands since, which no target uses
  /** For a test account in use. `holder`: the target that holds it, or the login turn of a single-session account.
   * `draining`: the targets whose sessions must end before an account made exclusive is leased. */
  account: { sharing: 'shared' | 'single-session' | 'exclusive'; holder: string | null; own: boolean; draining: string[] } | null
}

export function accountWords(a: NonNullable<Cred['account']>): string {
  const how = word('sharing', a.sharing)
  if (a.sharing === 'shared') return `${how}: any target logs in with it`
  if (a.own && a.holder) return `${a.holder}'s own`
  if (a.draining.length) return `${how}, once the sessions of ${a.draining.join(', ')} end`
  if (a.sharing === 'single-session') return a.holder ? `${how}, ${a.holder} is logging in` : `${how}, its login turn is free`
  return a.holder ? `${how}, leased to ${a.holder}` : `${how}, free`
}

export interface CredsModel extends IntelBase {
  creds: Cred[]
}

/** An account and what its logins were answered, counted by host. */
export interface AccountLine {
  id: string
  name: string
  services: string[]
  answers: Record<string, number>
  was: Record<string, number> // a right the host once gave that no longer stands
  claimed: number // its rights of which a session says more than a tool showed
  doubt: number // those a refusal puts in doubt
  untried: number // the target hosts it was not tried on
  last: string // its newest login, '' where only a tool's database shows one
}

export interface Realm {
  realm: string // `.` for the hosts' own accounts
  accounts: number
  opened: number // how many of them got in
}

/** The accounts under the filter, grouped by the best answer a login of theirs got, and what the filter offers. */
export interface AccessPage extends Grouped<AccountLine> {
  hosts: number // the hosts on which a use of a credential is recorded
  realms: Realm[]
  services: string[] // `-` for a record that names none
  answers: string[]
}

export interface AccessModel extends IntelBase {
  access: AccessPage
}

/** A right of an account, its login on one host over one service, or a host it was not tried on, each with its own of the
 * optional fields. */
export interface AccessTry extends Partial<Omit<Right, 'host' | 'service'>> {
  id: string
  host: string
  names: string[]
  row: string | null
  service?: string
  cred?: string
  was?: string
  count?: number // 0 for one that only a tool's database shows, which keeps no time
  last?: string
}

/** An account whole: its rights, its tries grouped by answer and the hosts it was not tried on last. */
export interface AccountRead extends AccountLine, Grouped<AccessTry> {
  creds: string[] // references
}

export interface CleanupItem {
  id: string
  what: string
  where?: string | null
  kind: string
  owner?: string | null
  removal?: string | null
  status: string
  note?: string | null
}

export interface Listener {
  port: number
  handler: string
  purpose?: string | null
}

export interface GuardrailBlock {
  agent: string
  model: string
  task_class: string
  scope_item?: string | null
  timestamp?: string | null
  operator_verdict: string
  note?: string | null
}

export interface OpsModel extends IntelBase {
  cleanup: CleanupItem[]
  owed: string[] // the ids of the cleanup still owed
  listeners: Listener[]
  guardrails: GuardrailBlock[]
  a: Record<string, Availability> // what the operator can do with a cleanup item
}

export interface Note {
  /** The ledger position of its event. The last line's is the `before` of the next page. */
  seq: number
  ts: string
  text: string
  category: string
}

export interface NotesModel extends IntelBase {
  counts: IntelCounts & { notes: number }
  notes: Note[]
  a: Record<string, Availability> // the `note` command, nothing for an archived engagement
}

// ---- display

/** The tone of a login's answer. An answer that is not listed is muted. */
export const ANSWER_TONE: Record<string, ChipTone> = { admin: 'ok', runs: 'ok', opened: 'ok', restricted: 'warn', locked: 'bad' }
export const ANSWER_DOT: Record<string, string> = { admin: 'bg-ok', runs: 'bg-ok', opened: 'bg-ok', restricted: 'bg-warn', locked: 'bg-bad' }

/** The colour of a log line, from the words of its `cls`. */
export function lineTone(cls: string): string {
  const kinds = cls.split(' ')
  if (kinds.includes('error')) return 'text-bad'
  if (kinds.includes('tool_call')) return 'text-code'
  if (kinds.includes('status')) return 'text-info'
  if (kinds.includes('tool_result') || kinds.includes('log')) return 'text-muted-foreground'
  return 'text-foreground'
}
