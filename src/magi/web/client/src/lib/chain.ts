// The state of the Chain view, which the page and the graph's overlay share. What shapes the drawing lives in the URL's
// query, so that a view can be shared. The link-status and text filters are lost with the page.
import { inject, provide, reactive, type InjectionKey } from 'vue'
import type { ChipTone } from '@/components/ui/list'
import type { Chain, ChainGoal, ChainPath } from '@/lib/activity'
import { CHAIN_SEVERITIES } from '@/lib/activity'
import { listOf, useQueryFilter } from '@/lib/queryFilter'

export type ChainMode = 'paths' | 'graph' | 'table'
export const MODES: { key: ChainMode; label: string }[] = [
  { key: 'paths', label: 'Paths' },
  { key: 'graph', label: 'Graph' },
  { key: 'table', label: 'Links' },
]

export interface ChainUi {
  mode: ChainMode
  focus: string | null // the node the operator focused, null to leave the choice to `focusOf`
  whole: boolean // draw a large chain whole, up to the cap, when no node is focused
  hops: number | null // the links drawn on either side of the focus, null for the server's default
  status: Record<'confirmed' | 'hypothesis' | 'failed', boolean> // the link statuses shown
  query: string // the text filter of the paths
  showFindings: boolean
  severities: string[] // those drawn as leaves while `showFindings`
  minSeverity: string | null // the lowest severity of finding drawn, null for all of them
  limit: number | null // the most nodes drawn, null for the server's default
}

/** A chain of more nodes than this opens its graph on one node's neighbourhood. */
export const FOCUS_ABOVE = 15
/** The severities drawn as leaves once "Show findings" is switched on. */
const LEAVES = ['critical', 'high']
const KEYS = ['view', 'focus', 'whole', 'findings', 'min_severity', 'hops', 'limit'] as const

const KEY: InjectionKey<ChainUi> = Symbol('chain-ui')

const count = (v: string | undefined) => {
  const n = Number(v)
  return Number.isInteger(n) && n > 0 ? n : null
}

export function provideChainUi(): ChainUi {
  const q = useQueryFilter(KEYS)
  const local = reactive({ status: { confirmed: true, hypothesis: true, failed: true }, query: '' })
  const ui: ChainUi = reactive({
    get mode() {
      const v = q.value('view')
      return MODES.find((m) => m.key === v)?.key ?? 'paths'
    },
    set mode(m: ChainMode) {
      q.set({ view: m === 'paths' ? undefined : m })
    },
    get focus() {
      return q.value('focus') ?? null
    },
    set focus(id: string | null) {
      q.set({ focus: id ?? undefined })
    },
    get whole() {
      return q.value('whole') === '1'
    },
    set whole(on: boolean) {
      q.set({ whole: on ? '1' : undefined })
    },
    get hops() {
      return count(q.value('hops'))
    },
    set hops(n: number | null) {
      q.set({ hops: n ? String(n) : undefined })
    },
    status: local.status,
    get query() {
      return local.query
    },
    set query(t: string) {
      local.query = t
    },
    get showFindings() {
      return q.value('findings') !== undefined
    },
    set showFindings(on: boolean) {
      q.set({ findings: on ? LEAVES.join(',') : undefined })
    },
    get severities() {
      const v = q.value('findings')
      return v === undefined ? LEAVES : listOf(v).filter((s) => (CHAIN_SEVERITIES as readonly string[]).includes(s))
    },
    set severities(list: string[]) {
      q.set({ findings: list.join(',') || 'none' })
    },
    get minSeverity() {
      const v = q.value('min_severity')
      return CHAIN_SEVERITIES.find((s) => s === v) ?? null
    },
    set minSeverity(s: string | null) {
      q.set({ min_severity: s ?? undefined })
    },
    get limit() {
      return count(q.value('limit'))
    },
    set limit(n: number | null) {
      q.set({ limit: n ? String(n) : undefined })
    },
  })
  provide(KEY, ui)
  return ui
}

export function useChainUi(): ChainUi {
  const ui = inject(KEY)
  if (!ui) throw new Error('the chain panes need a ChainView above them')
  return ui
}

/** The node the graph is focused on, null when it draws the whole chain. A large chain that nobody focused opens on its
 * most reached goal. */
export function focusOf(ui: ChainUi, chain: Chain): string | null {
  if (ui.focus) return ui.focus
  if (chain.nodes_total <= FOCUS_ABOVE || ui.whole) return null
  return chain.paths.goals[0]?.node ?? chain.nodes[0]?.id ?? null
}

/** The cap on the nodes after "Show more". */
export const moreNodes = (chain: Chain) => Math.min(chain.scope.limit_max, chain.scope.limit * 2)

export const LINK_TONE: Record<string, ChipTone> = { confirmed: 'ok', hypothesis: 'warn', failed: 'bad' }

/** How a path stands: as the weakest of its links, null when none of them has a status. */
export const pathStatus = (p: ChainPath): string | null =>
  ['failed', 'hypothesis', 'confirmed'].find((s) => p.hops.some((h) => h.status === s)) ?? null

/** A path's id in the URL, which holds while its states and links stay the same. */
export function pathId(p: ChainPath): string {
  let h = 5381
  for (const c of JSON.stringify([p.nodes, p.hops.map((x) => [x.via, x.finding])])) h = (Math.imul(h, 33) ^ c.charCodeAt(0)) >>> 0
  return h.toString(36)
}

export function spelled(n: { text: string; aliases: string[] }): string {
  return n.aliases.length ? `${n.text}\nalso written: ${n.aliases.join(' · ')}` : n.text
}

/** The paths of a goal that the filters keep. A link whose status is off hides its path, and a text that the goal's own
 * name holds keeps all of them. */
export function visiblePaths(goal: ChainGoal, ui: ChainUi, text: (id: string) => string): ChainGoal['paths'] {
  const q = ui.query.trim().toLowerCase()
  const goalHit = !q || text(goal.node).toLowerCase().includes(q)
  return goal.paths.filter((p) => {
    if (p.hops.some((h) => h.status && h.status in ui.status && !ui.status[h.status as keyof ChainUi['status']])) return false
    if (goalHit) return true
    const hay = [...p.nodes.map(text), ...p.hops.flatMap((h) => [h.via, h.finding ?? '', h.credential ?? ''])]
    return hay.some((t) => t.toLowerCase().includes(q))
  })
}
