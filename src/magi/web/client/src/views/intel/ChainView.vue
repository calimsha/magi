<script setup lang="ts">
// Intel › Chain: the compromise chain as the paths into each goal, as a graph, or as the recorded links. While there is
// no link to draw, the page lists the hosts that hold a finding, the worst first.
import { Maximize2, X } from '@lucide/vue'
import { computed, ref, watch } from 'vue'
import { useRoute, type RouteLocationRaw } from 'vue-router'
import ChainGraph from '@/components/intel/ChainGraph.vue'
import ChainStatusChips from '@/components/intel/ChainStatusChips.vue'
import HopPane from '@/components/intel/HopPane.vue'
import PathPane from '@/components/intel/PathPane.vue'
import { Button } from '@/components/ui/button'
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { FIELD, Groups, Lines, Segments, Split, type ChipText, type LineGroup, type LineRow } from '@/components/ui/list'
import { CHAIN_SEVERITIES, type Chain, type ChainModel, type FindingHost, type HopLine, type IntelCounts } from '@/lib/activity'
import { engPath, get } from '@/lib/api'
import { focusOf, LINK_TONE, MODES, pathId, pathStatus, provideChainUi, visiblePaths } from '@/lib/chain'
import { useEngagement } from '@/lib/engagement'
import { SEV_BAR } from '@/lib/findings'
import { plural } from '@/lib/format'
import { useCut, useGrouped, type Grouped } from '@/lib/grouped'
import { hostPath } from '@/lib/hosts'
import { readIntel, useIntel } from '@/lib/intel'
import { useResource } from '@/lib/live'
import { usePages, type ServerPage } from '@/lib/paging'
import { useOpen } from '@/lib/queryFilter'
import { word } from '@/lib/words'

const emit = defineEmits<{ counts: [counts: IntelCounts] }>()
const { eng, follow } = useEngagement()
const ui = provideChainUi()
const route = useRoute()
const { open, to, back } = useOpen()

/** The tab's read. Its pages are those of the hosts with a finding, which it holds while there is no link to draw. */
const read = useIntel(
  usePages<FindingHost, ChainModel & ServerPage<FindingHost>>(async (page) => {
    const m = await readIntel<ChainModel>(eng, 'chain', { page: page > 1 ? page : undefined })
    return { page, pages: 1, size: 0, total: 0, rows: [], ...m.hosts, ...m }
  }),
  (n) => emit('counts', n),
)
const m = computed(() => read.data.value)
const chain = computed(() => m.value?.chain)

// ---- the three readings
const modes = computed(() =>
  MODES.map((x) => ({ ...x, to: { query: { ...route.query, id: undefined, view: x.key === 'paths' ? undefined : x.key } } })),
)
const counts = computed(() => ({ paths: chain.value?.paths.goals.length ?? 0, graph: chain.value?.nodes_total ?? 0, table: m.value?.hops ?? 0 }))
const text = (id: string) => chain.value?.labels[id]?.text ?? id
const pane = computed(() => (ui.mode === 'graph' && chain.value?.linked ? null : open.value))
function inGraph(id: string) {
  ui.whole = false
  ui.focus = id
  ui.mode = 'graph'
}

// ---- the paths into each goal: the server sends the first ones of each
const statuses = computed(() => {
  const c: Record<string, number> = { confirmed: 0, hypothesis: 0, failed: 0 }
  for (const g of chain.value?.paths.goals ?? []) for (const p of g.paths) for (const s of new Set(p.hops.map((h) => h.status ?? ''))) if (s in c) c[s]!++
  return c
})
const LINK_DOT: Record<string, string> = { confirmed: 'bg-ok', hypothesis: 'bg-warn', failed: 'bg-bad' }
const link = (status: string | null): ChipText[] => (status ? [{ text: word('link-status', status), tone: LINK_TONE[status] ?? 'muted' }] : [])
const filtered = computed(() => !!ui.query.trim() || Object.values(ui.status).some((on) => !on))
/** Starts the id of the line that stands for a goal without a listed path. The line opens the graph around the goal. */
const GOAL = 'goal '
const FAR = { where: '', dot: 'bg-muted-foreground', says: 'no path listed', chips: [], end: '' }
const toPath = (id: string): RouteLocationRaw =>
  id.startsWith(GOAL) ? { query: { ...route.query, id: undefined, whole: undefined, view: 'graph', focus: id.slice(GOAL.length) } } : to(id)
const paths = useCut(() =>
  (chain.value?.paths.goals ?? []).map((g, i) => ({
    key: g.node,
    label: text(g.node),
    of: g.total || undefined,
    open: i < 8,
    note: `from ${plural(g.starts, 'start')}${g.total > g.paths.length ? `; the first ${g.paths.length} of ${g.total}${g.capped ? '+' : ''} are listed` : ''}`,
    lines: [
      ...(g.total || filtered.value ? [] : [{ ...FAR, id: GOAL + g.node, name: `No path of ${chain.value!.paths.depth} links or fewer: see it in the graph` }]),
      ...visiblePaths(g, ui, text).map((p) => ({
        id: pathId(p),
        name: p.nodes.map(text).join(' → '),
        where: p.hops.map((h) => h.via).filter(Boolean).join(', '),
        dot: LINK_DOT[pathStatus(p) ?? ''] ?? 'bg-muted-foreground',
        says: pathStatus(p) ?? 'no status',
        chips: [...link(pathStatus(p)), ...[...new Set(p.hops.flatMap((h) => h.finding ?? []))].slice(0, 2).map((f) => ({ text: f, tone: 'muted' as const }))],
        end: plural(p.hops.length, 'link'),
      })),
    ],
  })),
)

// ---- the links, by status
const hops = useGrouped<HopLine, Grouped<HopLine>>((asked) => get(`${engPath(eng)}/frags/hops`, asked))
follow(hops)
const links = computed<LineGroup[]>(() =>
  (hops.data.value?.groups ?? []).map((g) => ({
    key: g.key || 'none',
    label: g.key ? word('link-status', g.key) : 'no status recorded',
    total: g.total,
    of: g.total,
    left: g.left,
    open: true,
    lines: g.rows.map((h) => ({
      id: h.id,
      name: `${h.from} → ${h.to}`,
      where: h.via,
      dot: LINK_DOT[g.key] ?? 'bg-muted-foreground',
      says: h.status ?? 'no status',
      chips: [h.finding, h.credential && 'with a credential'].flatMap((t) => (t ? [{ text: t, tone: 'muted' as const }] : [])),
      end: `link ${h.id}`,
    })),
  })),
)

// ---- no link: the hosts that hold a finding
const NO_HOST = 'none'
const hosts = computed<LineRow[]>(() =>
  (m.value?.rows ?? []).map((h) => {
    const held = CHAIN_SEVERITIES.filter((k) => h.counts[k])
    const says = (k: string) => `${h.counts[k]} ${word('severity', k).toLowerCase()}`
    return {
      id: h.host || NO_HOST,
      name: h.host || 'No host named',
      where: h.worst,
      dot: SEV_BAR[held[0] ?? ''] ?? 'bg-muted-foreground',
      says: held.length ? says(held[0]!) : '',
      chips: held.map((k) => ({ text: says(k), tone: k })),
      end: '',
      mono: true,
    }
  }),
)
const toHost = (id: string): RouteLocationRaw => (id === NO_HOST ? `/e/${eng.type}/${eng.slug}/findings` : hostPath(eng, id))

// ---- the graph: the tab's own read holds the whole chain up to the server's cap, any other drawing is a read apart
const focus = computed(() => (chain.value ? focusOf(ui, chain.value) : null))
const reread = computed(() => ui.mode === 'graph' && !!chain.value && (ui.showFindings || focus.value !== null || !!ui.minSeverity || !!ui.limit || !!ui.hops))
const asked = computed(() => ({
  findings: ui.showFindings ? ui.severities.join(',') : '',
  focus: focus.value,
  min_severity: ui.minSeverity,
  limit: ui.limit ? String(ui.limit) : null,
  hops: ui.hops ? String(ui.hops) : null,
}))
const fresh = useResource(() => (reread.value ? get<{ chain: Chain }>(`${engPath(eng)}/frags/chain`, asked.value) : Promise.resolve(null)))
watch([reread, () => JSON.stringify(asked.value)], () => void fresh.reload())
follow(fresh)
const graph = computed(() => (reread.value ? (fresh.data.value?.chain ?? null) : chain.value))

// The overlay closes when a link inside it goes elsewhere, not when its own filters write the query.
const expanded = ref(false)
watch(
  () => `${route.path}|${String(route.query.sub)}|${ui.mode}`,
  () => (expanded.value = false),
)
</script>

<template>
  <Split :open="pane">
    <template #above>
      <slot name="segments" />
      <p v-if="read.error.value" class="mb-3 text-sm text-bad">{{ read.error.value }}</p>
      <p v-if="!chain && !read.error.value" class="text-sm text-muted-foreground">Loading…</p>
      <p v-if="chain && !chain.linked" class="mb-3 max-w-[80ch] text-sm">
        <b class="font-semibold">No chain link is recorded, so there is no attack path to draw.</b>
        {{ m!.total ? 'The hosts that hold a finding, the worst first:' : 'No host holds a finding yet.' }}
      </p>
      <div v-if="chain?.linked" class="mb-3 flex flex-wrap items-center gap-3">
        <Segments :subs="modes" :current="ui.mode" :counts="counts" says="Read the chain as" />
        <template v-if="ui.mode === 'paths'">
          <input v-model="ui.query" type="search" placeholder="States, techniques, findings" aria-label="Find a path" :class="[FIELD, 'w-64']" />
          <ChainStatusChips :counts="statuses" label="paths with" />
        </template>
        <Button v-if="ui.mode === 'graph'" type="button" variant="outline" class="ml-auto" @click="expanded = true"><Maximize2 /> Expand</Button>
      </div>
      <p v-if="chain?.linked && ui.mode === 'paths'" class="mb-3 max-w-[80ch] text-[13px] text-muted-foreground">
        A group is a state the chain ends in, a line a way there from where an attacker starts. A line opens its links.
      </p>
    </template>

    <template v-if="chain?.linked">
      <template v-if="ui.mode === 'paths'">
        <Groups v-if="paths.groups.value.length" :groups="paths.groups.value" :to="toPath" :current="pane" @more="paths.more" />
        <p v-else class="text-sm text-muted-foreground" role="status">No path matches the filters.</p>
        <p v-if="chain.paths.more" class="mt-2 text-[13px] text-muted-foreground">{{ chain.paths.more }} more goals are not listed.</p>
      </template>
      <template v-else-if="ui.mode === 'graph'">
        <ChainGraph v-if="graph" :chain="graph" :all="chain" :loading="fresh.loading.value" />
        <p v-else class="text-sm text-muted-foreground">Drawing the graph…</p>
      </template>
    </template>
    <Lines v-else-if="hosts.length" :lines="hosts" :to="toHost" :current="null" :more="read.left.value ? `Show more of the ${read.left.value} left` : undefined" @more="read.more" />
    <Groups
      v-if="links.length && (ui.mode === 'table' || !chain?.linked)"
      :groups="links"
      :to="to"
      :current="pane"
      :class="!chain?.linked && 'mt-5'"
      @more="hops.more($event === 'none' ? '' : $event)"
    />

    <template #pane>
      <PathPane v-if="chain?.linked && ui.mode === 'paths'" :id="open!" :key="open!" :chain="chain" :back="back" @graph="inGraph" />
      <HopPane v-else :id="open!" :key="`${open} link`" :back="back" />
    </template>
  </Split>

  <Dialog v-if="chain?.linked" v-model:open="expanded">
    <DialogContent :show-close-button="false" class="flex h-[calc(100dvh-2rem)] w-[calc(100vw-2rem)] max-w-none flex-col gap-3 overflow-y-auto p-5 sm:max-w-none">
      <DialogHeader class="flex-row items-center justify-between gap-3">
        <div>
          <DialogTitle class="text-sm">Compromise chain</DialogTitle>
          <DialogDescription class="sr-only">The chain's graph, at a larger size.</DialogDescription>
        </div>
        <DialogClose as-child><Button variant="outline" size="sm"><X /> Close</Button></DialogClose>
      </DialogHeader>
      <ChainGraph v-if="graph" expanded :chain="graph" :all="chain" :loading="fresh.loading.value" />
    </DialogContent>
  </Dialog>
</template>
