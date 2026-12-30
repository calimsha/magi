// What every page's frame shows, the inbox and the engagements, kept current by the page's change stream. A page opens
// a single change stream, which also follows the engagement it shows, because a browser allows few connections to an
// origin.
import { reactive } from 'vue'
import { get, type EngRef } from './api'
import { eventSource } from './sse'
import type { Grouped } from './grouped'
import type { EngagementLine, Gate, UnreadableLedger } from './types'

/** Its groups are `active`, the engagements that run or wait for the operator, and `rest`. */
export type EngagementsList = Grouped<EngagementLine>

export const shell = reactive({
  inbox: [] as Gate[],
  unreadable: [] as UnreadableLedger[],
  index: null as EngagementsList | null,
  error: null as string | null,
})

export async function refreshShell() {
  try {
    const [inbox, index] = await Promise.all([
      get<{ gates: Gate[]; unreadable: UnreadableLedger[] }>('/api/inbox'),
      get<EngagementsList>('/api/engagements'),
    ])
    shell.inbox = inbox.gates
    shell.unreadable = inbox.unreadable
    shell.index = index
    shell.error = null
  } catch (e) {
    shell.error = e instanceof Error ? e.message : String(e)
  }
}

/** What the stream said of the engagement it follows. */
export interface Moved {
  names: ReadonlySet<string> // parts of its ledger, `ledger` for all of it, `run` or `tick`
  opened: boolean // the stream has just begun, and what was read before may be older than its first sample
}
type Follower = { eng: EngRef; onChange: (moved: Moved) => void }

/** How long events are gathered, so that a burst of writes is read once and not once per event. */
export const COALESCE_MS = 300

let stream: EventSource | null = null
let follower: Follower | null = null
let gathered: { shell: boolean; names: Set<string>; opened: boolean } | null = null
let timer: number | undefined

function settle() {
  timer = undefined
  const events = gathered
  gathered = null
  if (!events) return
  if (events.shell) void refreshShell()
  if (events.names.size || events.opened) follower?.onChange(events)
}

function gather(named: string[], opened: boolean) {
  gathered ??= { shell: false, names: new Set(), opened: false }
  gathered.opened ||= opened
  for (const k of named)
    if (k.includes('/')) gathered.shell = true // an engagement by its `<dir>/<slug>`
    else gathered.names.add(k)
  timer ??= window.setTimeout(settle, COALESCE_MS)
}

/** Drops what was gathered of the engagement followed until now, which is not to be told to the next one. */
function forget() {
  if (gathered) gathered = { shell: gathered.shell, names: new Set(), opened: false }
}

function open() {
  stream?.close()
  const q = follower ? `?engagement=${encodeURIComponent(`${follower.eng.type}/${follower.eng.slug}`)}` : ''
  const es = eventSource(`/api/stream${q}`)
  stream = es
  let first = true // the first event names every source, and the page has just read them. That of a reconnection is heard.
  es.addEventListener('change', (ev) => {
    const { changed } = JSON.parse((ev as MessageEvent).data) as { changed: string[] }
    gather(first ? [] : changed, first)
    first = false
  })
}

/** Loads the frame's data and opens the page's stream. A second call does nothing. */
export function startShell() {
  if (stream) return
  void refreshShell()
  open()
}

/** Follows the engagement `eng` on the page's stream until the returned function is called. */
export function follow(eng: EngRef, onChange: (moved: Moved) => void): () => void {
  const mine: Follower = { eng, onChange }
  follower = mine
  forget()
  open()
  return () => {
    if (follower !== mine) return
    follower = null
    forget()
    open()
  }
}
