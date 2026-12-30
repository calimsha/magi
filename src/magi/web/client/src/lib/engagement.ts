// What the views of an engagement's page share: the engagement, its frame and what its stream says moved. An answer
// that says what it was built from is read again when the stream names that (`follow`). For any other a view watches
// `signals`.
import { inject, provide, reactive, shallowRef, watch, type InjectionKey } from 'vue'
import type { RouteLocationNormalized, RouteLocationRaw } from 'vue-router'
import type { EngRef } from './api'
import type { Resource } from './live'
import type { Moved } from './shell'
import type { Frame } from './types'

export interface EngagementPage {
  eng: EngRef
  frame: Resource<Frame>
  /** Counters that go up when the stream names a write of the ledger, the run, or its beat. */
  signals: Record<'write' | 'run' | 'tick', number>
  /** Reads `res` again whenever what it was built from moved, while the component lives. */
  follow: (res: Resource<unknown>) => void
  tell: (moved: Moved) => void // what the stream said
}

const wrote = (names: ReadonlySet<string>) => [...names].some((k) => k !== 'run' && k !== 'tick')

/** Whether `res` has to be read again after `moved`. One whose last read failed or is still under way always has to:
 * that answer may be older than the change. */
function stale(res: Resource<unknown>, { names, opened }: Moved): boolean {
  const reads = (res.data.value as { reads?: string[] | null } | null)?.reads
  if (res.loading.value || res.error.value || (opened && reads)) return true
  return reads ? names.has('ledger') || reads.some((k) => names.has(k)) : wrote(names)
}

const KEY: InjectionKey<EngagementPage> = Symbol('engagement')

export function provideEngagement(eng: EngRef, frame: Resource<Frame>): EngagementPage {
  const last = shallowRef<Moved>({ names: new Set(), opened: false })
  const signals = reactive({ write: 0, run: 0, tick: 0 })
  const page: EngagementPage = {
    eng,
    frame,
    signals,
    follow: (res) => watch(last, (moved) => stale(res, moved) && void res.reload(), { flush: 'sync' }),
    tell(moved) {
      last.value = moved
      if (wrote(moved.names)) signals.write++
      if (moved.names.has('run')) signals.run++
      if (moved.names.has('tick')) signals.tick++
    },
  }
  provide(KEY, page)
  return page
}

/** The engagement of the page, null on a page of the host's. */
export const useEng = (): EngRef | null => inject(KEY, null)?.eng ?? null

export function useEngagement(): EngagementPage {
  const page = inject(KEY)
  if (!page) throw new Error('useEngagement outside an engagement page')
  return page
}

/** The server's tabs (`TABS` of `web/tabs`), each with the pages of the client that show it. `also`: a second route of
 * the same page. */
export const TAB: Record<string, { label: string; path: string; also?: string }[]> = {
  console: [{ label: 'Overview', path: '' }],
  targets: [{ label: 'Targets', path: '/targets', also: '/hosts' }],
  findings: [{ label: 'Findings', path: '/findings' }],
  activity: [{ label: 'Activity', path: '/activity' }],
  intel: [
    { label: 'Intel', path: '/intel' },
    { label: 'Planner', path: '/assistant' },
    { label: 'Notes', path: '/notes' },
  ],
  settings: [{ label: 'Settings', path: '/settings' }],
}

const ENGAGEMENT_PAGE = /^\/e\/[^/]+\/[^/]+\/?$/

/** The route of the tab that a URL of the form `/e/<type>/<slug>?tab=<name>` names, with the rest of its query.
 * Undefined for any other URL and for a name that is no tab. */
export function legacyTab(to: RouteLocationNormalized): RouteLocationRaw | undefined {
  const { tab, ...query } = to.query
  const page = typeof tab === 'string' ? TAB[tab]?.[0] : undefined
  if (!page || !ENGAGEMENT_PAGE.test(to.path)) return undefined
  return { path: to.path.replace(/\/$/, '') + page.path, query, hash: to.hash, replace: true }
}
