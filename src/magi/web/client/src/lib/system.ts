// What the System page, the audit log, the Archive and the new-engagement form read, and the tones of their states.
import { computed, inject, onBeforeUnmount, provide, ref, watch, type InjectionKey, type Ref } from 'vue'
import { ApiError, get, toLogin } from './api'
import { useResource, type Resource } from './live'
import type { ServerPage } from './paging'
import type { Ago, Availability, EngPair } from './types'
import { word } from './words'

// ---- read models

export interface Component {
  key: string
  title: string
  installed: string | null
  pinned: string | null
  latest: string | null
  outdated: boolean | null
  error: string | null
  missing: string | null // why the runner's image lacks it, and how to build one that has it
}

export interface RunnerRow {
  runner: string
  container: string | null
  status: string
  auth: string | null
  conform: string | null
  guard: string[] // the live work that keeps the runner from being updated, restarted or stopped
  components: Component[]
}

export interface BindingHealth {
  name: string
  runner: string | null
  model: string | null
  conform: string
  why: string // what its failed test came to, or why its runner's record cannot be read
}

/** A cool-down in force. */
export interface Cooling {
  key: string // the provider, or the model when that one cools alone
  provider: string
  model: string
  cause: string
  until: string
  note: string
  bindings: string[]
}

export interface RunnersModel {
  runners: RunnerRow[]
  outdated: (Component & { runner: string })[]
  bindings: BindingHealth[]
  cooling: Cooling[]
  guard: string[]
  live: string[]
  sessions: Record<string, string>
  error: string | null
  conform_help: Record<string, string>
}

export interface ConformJob {
  id: string
  cmd: string
  where: string
  started: number
  ended: number | null
  code: number | null
  error: string | null
  running: boolean
  elapsed: string
}

export interface ConformModel {
  job: ConformJob | null
  tail: string
  running: boolean
}

export interface PruneCount {
  count: number
  bytes: number
}

export interface PruneRow {
  runner: string
  container?: string
  status?: string
  kept_sessions?: number
  kept_workers?: number
  archived?: PruneCount
  orphan?: PruneCount
  total?: PruneCount
  error?: string | null
}

export interface PruneModel {
  rows: PruneRow[]
  live: string[]
  /** The engagements whose ledger is too old to read. While there is one, no orphan is listed: it may belong to it. */
  skipped: string[]
  total: { count: number; bytes: number; runners: number }
}

export interface ComposeService {
  service: string
  name: string
  status: string
  image: string
}

export interface ComposeModel {
  services: ComposeService[]
  error: string | null
}

export interface AgentModel {
  agent: { ok?: boolean; compose?: string; wrapper?: string; error?: string }
  wrapper: { installed: string | null; latest: string | null; outdated: boolean | null }
}

export interface AgentJob {
  id: string
  cmd: string
  running: boolean
  code: number | null
  started: number
  ended: number | null
  output: string
}

export interface AgentJobs {
  jobs: AgentJob[]
  error: string | null
}

export interface AuditRow {
  ts?: string
  action?: string
  detail?: string
  engagement: string | null
  outcome?: string
  status?: number | null
  client?: string | null
  ua?: string
  form?: Record<string, string>
}

export interface AuditFilters {
  engagement: string
  action: string
  outcome: string
}

export interface AuditModel extends ServerPage<AuditRow> {
  engagements: string[]
  actions: { id: string; label: string }[]
  truncated: boolean
  filters: AuditFilters
  filtered: boolean
  outcomes: string[]
  no_engagement: string
  file: string
  archives: string[]
}

export interface ArchivedRow extends EngPair {
  type: string
  name: string
  slug: string
  when: Ago | null
  error: string | null // why its ledger cannot be read
}

export interface CreateWork {
  name: string
  description: string
  scope_kinds: string[]
  per_finding: boolean
  depth: Record<string, string> // by target owner, the depth an engagement gets when none is picked
}

export interface CreateOwner {
  name: string
  dir: string
  description: string
  default_mode: string
  modes: string[]
}

export interface SettingSpec {
  key: string
  kind: string
  help: string
  choices: string[]
  per_finding: boolean
}

export interface CreateModel {
  works: CreateWork[]
  owners: CreateOwner[]
  default: EngPair // that of the engagement worked on last
  taken: string[] // the engagements there are, each as `<directory>/<name>`
  modes: string[]
  depth: SettingSpec
  platform: SettingSpec
  platform_default: string
  ineligible: SettingSpec
  list_max: number // bytes that a list of hosts may hold
}

/** How the server reads a scope line of the form. */
export interface ScopeLine {
  line: string
  kind: string | null
  value: string | null
  commit: string | null
  first: boolean // the client asked for it to go first
  hint: string
  error: string
  allowed: boolean
}

export const workLabel = (work: string) => word('work', work)
export const ownerLabel = (owner: string) => word('owner', owner)

export const pairLabel = (p: EngPair) => `${workLabel(p.work)} · ${ownerLabel(p.owner)}`

interface ScopeAnswer {
  entries: ScopeLine[]
}

export async function scopePreview(work: string, lines: string[]): Promise<ScopeLine[]> {
  const q = new URLSearchParams({ work })
  for (const l of lines) q.append('line', l)
  const r = await fetch(`/api/create/scope?${q}`, { headers: { Accept: 'application/json' } })
  if (r.status === 401) toLogin()
  if (!r.ok) throw new ApiError(r.status, r.statusText)
  const answer = (await r.json()) as ScopeAnswer
  return answer.entries
}

// ---- reads that stay current

const SYSTEM = '/api/system'

/** `useResource`, reloaded every `ms` while the page is visible. */
function usePolled<T>(load: () => Promise<T | null>, ms: number | (() => number)): Resource<T> {
  const r = useResource(load)
  let timer: ReturnType<typeof setTimeout> | undefined
  let stopped = false
  const every = () => (typeof ms === 'number' ? ms : ms())
  const tick = async () => {
    if (!document.hidden) await r.reload()
    if (!stopped) timer = setTimeout(tick, every())
  }
  timer = setTimeout(tick, every())
  onBeforeUnmount(() => {
    stopped = true
    clearTimeout(timer)
  })
  return r
}

export interface HostModel {
  live: string[] // the live runs
  a: Record<string, Availability> // the host commands, by slug
}

export const hostModel = () => get<HostModel>(SYSTEM)

export interface SystemPage {
  live: Resource<HostModel>
  a: Ref<Record<string, Availability> | undefined>
  runners: Resource<RunnersModel>
  conform: Resource<ConformModel>
  prune: Resource<PruneModel>
  compose: Resource<ComposeModel>
  agent: Resource<AgentModel>
  jobs: Resource<AgentJobs>
  refresh: () => Promise<void> // to call after a host command
}

const KEY: InjectionKey<SystemPage> = Symbol('system')

/** The System page's reads, polled at their own paces and provided to the components of the page. */
export function provideSystem(): SystemPage {
  const live = usePolled(hostModel, 10000)
  const runners = usePolled(() => get<RunnersModel>(`${SYSTEM}/runners`), 20000)
  const conformRunning = ref(false)
  const conform = usePolled(
    () => get<ConformModel>(`${SYSTEM}/conform`),
    () => (conformRunning.value ? 3000 : 20000),
  )
  const prune = useResource(() => get<PruneModel>(`${SYSTEM}/prune`))
  const compose = usePolled(() => get<ComposeModel>(`${SYSTEM}/compose`), 15000)
  const agent = usePolled(() => get<AgentModel>(`${SYSTEM}/agent`), 30000)
  const jobs = usePolled(() => get<AgentJobs>(`${SYSTEM}/agent/jobs`), 5000)

  // a conform job that ends changes the bindings' results, and live work changes what can be pruned
  watch(
    () => conform.data.value?.running,
    (now, was) => {
      conformRunning.value = !!now
      if (was && !now) void runners.reload()
    },
  )
  watch(
    () => live.data.value?.live.join('|'),
    () => void prune.reload(),
  )

  async function refresh() {
    await Promise.all([live, runners, conform, prune, compose, agent, jobs].map((x) => x.reload()))
  }

  const page: SystemPage = { live, a: computed(() => live.data.value?.a), runners, conform, prune, compose, agent, jobs, refresh }
  provide(KEY, page)
  return page
}

export function useSystem(): SystemPage {
  const page = inject(KEY)
  if (!page) throw new Error('useSystem outside the System page')
  return page
}

// ---- words

export type Tone = 'ok' | 'warn' | 'bad' | 'muted'

export const statusTone = (status: string): Tone => (status === 'running' ? 'ok' : 'bad')

/** The tone of a binding's last full model test. Bad marks a binding that no session is given. */
export const bindingTone = (c: string): Tone => (c === 'ok' ? 'ok' : c === 'failed' || c === 'unreadable' ? 'bad' : 'warn')

export const runnerConformTone = (c: string): Tone =>
  c === 'ok' ? 'ok' : c.startsWith('failed') || c.startsWith('unreadable') ? 'bad' : 'warn'

export const outcomeTone = (o: string | undefined): Tone =>
  o === 'ok' || o === 'open' ? 'ok' : o === 'refused' ? 'warn' : o === 'error' ? 'bad' : 'muted'

/** A byte count in short, such as `1.5K`. */
export function fmtBytes(n: number): string {
  let size = n
  for (const unit of ['B', 'K', 'M', 'G']) {
    if (size < 1024 || unit === 'G') return unit === 'B' ? `${size.toFixed(0)}${unit}` : `${size.toFixed(1)}${unit}`
    size /= 1024
  }
  return `${n}B`
}

/** The date and the time of a UTC stamp. */
export function auditTime(ts: string | undefined): [string, string] {
  const [date = '', time = ''] = (ts ?? '').replace('Z', '').split('T')
  return [date, time]
}
