<script setup lang="ts">
// Intel › Chain: Path, the ways to the ends of the run, and Hosts (`?view=hosts`), offered where footholds are on several
// hosts. Under Path stand the links that no picture draws, such as those of an older engagement. `?id=` names what is open: a step
// or a goal, a host, or a link by its number.
import { useEventListener } from '@vueuse/core'
import { computed, nextTick, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import HopPane from '@/components/intel/HopPane.vue'
import { Groups, Segments, Split, type LineGroup } from '@/components/ui/list'
import { LINK_DOT, type ChainModel, type HopLine, type IntelCounts } from '@/lib/activity'
import { engPath, get } from '@/lib/api'
import { pickAt } from '@/lib/draw'
import { useEngagement } from '@/lib/engagement'
import { useGrouped, type Grouped } from '@/lib/grouped'
import { readIntel, useIntel } from '@/lib/intel'
import { useResource } from '@/lib/live'
import { useOpen } from '@/lib/queryFilter'
import { word } from '@/lib/words'
import HostsView from './HostsView.vue'
import PathView from './PathView.vue'

const emit = defineEmits<{ counts: [counts: IntelCounts] }>()
const { eng, follow } = useEngagement()
const route = useRoute()
const router = useRouter()
const { open, to, back } = useOpen()
const view = computed(() => (route.query.view === 'hosts' ? 'hosts' : 'path'))

const read = useIntel(useResource(() => readIntel<ChainModel>(eng, 'chain', { view: view.value === 'hosts' ? 'hosts' : undefined })), (n) => emit('counts', n))
const { data, error } = read
watch(view, () => read.reload())
const views = computed(() => {
  const { view: _view, id: _id, ...query } = route.query
  return [
    { key: 'path', label: 'Path', to: { query } },
    { key: 'hosts', label: 'Hosts', to: { query: { ...query, view: 'hosts' } } },
  ]
})

const link = computed(() => (view.value === 'path' && open.value && /^\d+$/.test(open.value) ? open.value : null))
const picked = computed(() => (link.value ? null : open.value))
/** Opens `id`. Null closes what is open, and the keyboard goes on where it stands in the picture. */
async function pick(id: string | null) {
  const was = picked.value
  await router.replace(to(id ?? undefined))
  if (id || !was) return
  await nextTick()
  pickAt(was)?.focus()
}
useEventListener('keydown', (ev: KeyboardEvent) => {
  if (ev.key === 'Escape' && picked.value && !ev.defaultPrevented) void pick(null)
})
// a refresh may move what has the focus to another place in the picture, which takes the focus from it
watch(data, async () => {
  const id = document.activeElement?.getAttribute('data-pick')
  if (!id) return
  await nextTick()
  const at = pickAt(id)
  if (at !== document.activeElement) at?.focus({ preventScroll: true })
})

const hops = useGrouped<HopLine, Grouped<HopLine>>((asked) => get(`${engPath(eng)}/frags/hops`, asked))
follow(hops)
const links = computed<LineGroup[]>(() =>
  (hops.data.value?.groups ?? []).map((g) => ({
    key: g.key || 'none',
    label: g.key ? word('link-status', g.key) : 'no status recorded',
    total: g.total,
    of: g.total,
    left: g.left,
    open: !!link.value,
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
</script>

<template>
  <div>
    <div class="flex flex-wrap items-start justify-between gap-x-4">
      <slot name="segments" />
      <Segments v-if="data?.several || view === 'hosts'" :subs="views" :current="view" says="View" class="mb-3" />
    </div>
    <p v-if="error" class="mb-3 text-sm text-bad">{{ error }}</p>
    <p v-else-if="!data" class="text-sm text-muted-foreground">Loading…</p>
    <template v-if="data">
      <HostsView v-if="view === 'hosts' && data.map" :model="data.map" :open="picked" @pick="pick" />
      <PathView v-else-if="view === 'path' && data.path" :model="data.path" :open="picked" @pick="pick" />
      <section v-if="view === 'path' && data.hops" class="mt-4">
        <h2 class="mb-2 text-sm font-semibold">Links that no step shows</h2>
        <p class="mb-2 text-xs text-muted-foreground">They were taken back, or recorded without the places they join.</p>
        <p v-if="hops.error.value" class="text-sm text-bad">{{ hops.error.value }}</p>
        <Split :open="link">
          <Groups v-if="links.length" :groups="links" :to="to" :current="link" @more="hops.more($event === 'none' ? '' : $event)" />
          <template #pane><HopPane :id="link!" :key="link!" :back="back" /></template>
        </Split>
      </section>
    </template>
  </div>
</template>
