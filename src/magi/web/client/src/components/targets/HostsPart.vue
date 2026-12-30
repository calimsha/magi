<script setup lang="ts">
// The list of hosts in the server's order, a group for each band. Those above the line where promotion by itself stops
// start open, and the first one under it. The words of a band, a reason and a label are the server's. The filter lives
// in the URL.
import { SlidersHorizontal, X } from '@lucide/vue'
import { computed, ref, watch } from 'vue'
import type { RouteLocationRaw } from 'vue-router'
import HostPane from '@/components/targets/HostPane.vue'
import { Button } from '@/components/ui/button'
import { FIELD, Groups, SearchBar, Split, type LineGroup } from '@/components/ui/list'
import { engPath, get } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import { plural } from '@/lib/format'
import { useGrouped } from '@/lib/grouped'
import { hostChips, hostPath, type HostLine, type HostsList } from '@/lib/hosts'
import { useQueryFilter } from '@/lib/queryFilter'
import { word } from '@/lib/words'

defineProps<{ open: string | null }>()
const { eng, follow } = useEngagement()
const KEYS = ['q', 'port', 'service', 'signal', 'label', 'cluster', 'firsts'] as const
const filter = useQueryFilter(KEYS, [])
const text = filter.bound('q')
const port = filter.bound('port')
const service = filter.bound('service')
const asked = () => Object.fromEntries(KEYS.map((k) => [k, filter.value(k)]))
/** How many of the filters behind the control are set. */
const set = computed(() => KEYS.filter((k) => k !== 'q' && filter.value(k)).length)
const filtered = computed(() => !!(set.value || filter.value('q')))
const more = ref(set.value > 0)

const read = useGrouped<HostLine, HostsList>((page) => get(`${engPath(eng)}/tabs/targets`, { sub: 'hosts', ...asked(), ...page }))
follow(read)
watch(asked, (now, was) => JSON.stringify(now) !== JSON.stringify(was) && void read.restart())
const m = computed(() => read.data.value)

/** The first band under the floor, before which its line is drawn. */
const under = computed(() => m.value?.groups.find((g) => !m.value!.bands[g.key]?.promotes)?.key)
const groups = computed<LineGroup[]>(() =>
  (m.value?.groups ?? []).map((g) => {
    const band = m.value!.bands[g.key]
    return {
      key: g.key,
      label: band?.says ?? g.key,
      total: g.total,
      of: m.value!.tally[g.key] ?? g.total,
      left: g.left,
      open: filtered.value || !!band?.promotes || g.key === under.value,
      rule: g.key === under.value ? m.value!.floor.says : undefined,
      hint: band?.asks ? `What you can do: ${band.asks}.` : undefined,
      lines: g.rows.map((h) => ({
        id: h.id,
        name: h.name,
        where: h.where,
        dot: h.target ? 'bg-ok' : band?.promotes ? 'bg-warn' : 'bg-muted-foreground',
        says: h.target ? 'Target' : (band?.says ?? ''),
        chips: hostChips(h),
        end: `#${h.place}`,
        mono: true,
      })),
    }
  }),
)
const sentence = computed(() => {
  const x = m.value
  if (!x) return ''
  if (!x.of) return 'No host is on the list yet: the recon fills it.'
  return `${plural(x.of, 'host')}${filtered.value ? `, ${x.total} of which match` : ''}: ${x.floor.above} would become targets by themselves.`
})

// ---- the labels by group, one of each in the filter
const labels = computed(() => {
  const out = new Map<string, HostsList['labels']>()
  for (const l of m.value?.labels ?? []) out.set(l.group, [...(out.get(l.group) ?? []), l])
  return out
})
function setLabel(group: string, id: string) {
  const others = (m.value?.f.labels ?? []).filter((x) => !labels.value.get(group)?.some((l) => l.id === x))
  filter.set({ label: [...others, id].filter(Boolean).join(',') || undefined })
}

/** What the recon did and left, each part a heading that opens above the list. */
const beside = computed(() =>
  [
    { title: 'What the recon left', lines: m.value?.left ?? [] },
    { title: 'What became of the hosts', lines: m.value?.accounts ?? [] },
  ].filter((p) => p.lines.length),
)

const to = (id: string): RouteLocationRaw => ({ path: hostPath(eng, id), query: filter.route.query })
const back = computed<RouteLocationRaw>(() => ({ path: hostPath(eng), query: filter.route.query }))
</script>

<template>
  <Split :open="open">
    <template #above>
      <slot name="segments" />
      <p v-if="read.error.value" class="mb-3 text-sm text-bad">{{ read.error.value }}</p>
      <p v-if="m" class="max-w-[80ch] text-sm font-semibold">{{ sentence }}</p>
      <p v-else-if="!read.error.value" class="text-sm text-muted-foreground">Loading…</p>
      <p class="mt-1 max-w-[80ch] text-[13px] text-muted-foreground">Every host the recon met, in the order to look at them. A line opens all that is recorded of one.</p>
      <details v-for="p in beside" :key="p.title" class="mt-1 text-[13px]">
        <summary class="cursor-pointer py-1 text-muted-foreground hover:text-foreground">{{ p.title }} ({{ p.lines.length }})</summary>
        <ul class="mb-2 max-w-[90ch] list-disc space-y-1 pl-5 wrap-anywhere"><li v-for="line in p.lines" :key="line">{{ line }}</li></ul>
      </details>
      <SearchBar v-if="m?.of" v-model="text" noun="host" find="Host, address, CIDR or group" :total="m.total" :of="m.of" :filtered="filtered" @clear="filter.clear()">
        <Button type="button" variant="outline" :aria-expanded="more" aria-controls="host-filters" @click="more = !more"
          ><SlidersHorizontal /> Filters<template v-if="set"> ({{ set }})</template></Button
        >
      </SearchBar>
      <div v-if="m?.of" v-show="more" id="host-filters" role="group" aria-label="Filters" class="flex flex-wrap items-center gap-2 pb-2">
        <input v-model="port" type="number" min="1" max="65535" placeholder="Port" aria-label="Open port" :class="[FIELD, 'w-24']" />
        <input v-model="service" type="search" placeholder="Service or product" aria-label="Service or product of an open port" :class="[FIELD, 'w-44']" />
        <select aria-label="Reason" :class="[FIELD, 'w-80']" @change="filter.set({ signal: ($event.target as HTMLSelectElement).value })">
          <option value="" :selected="!m.f.signal">Any reason</option>
          <option v-for="s in m.signals" :key="s.id" :value="s.id" :selected="s.id === m.f.signal">{{ s.total }} · {{ s.says }}</option>
        </select>
        <select
          v-for="[group, some] in labels"
          :key="group"
          :aria-label="word('label-group', group)"
          :class="[FIELD, 'w-52']"
          @change="setLabel(group, ($event.target as HTMLSelectElement).value)"
        >
          <option value="" :selected="!some.some((l) => m!.f.labels.includes(l.id))">{{ word('label-group', group) }}</option>
          <option v-for="l in some" :key="l.id" :value="l.id" :selected="m.f.labels.includes(l.id)">{{ l.total }} · {{ l.says }}</option>
        </select>
        <label class="flex items-center gap-2 text-sm" title="A group: hosts that are the same thing many times over">
          <input type="checkbox" :checked="m.f.firsts" @change="filter.set({ firsts: m.f.firsts ? undefined : '1' })" /> Show one host of each group
        </label>
        <p v-if="m.f.cluster" class="flex w-full flex-wrap items-center gap-2 text-[13px] text-muted-foreground">
          <span class="min-w-0 wrap-anywhere">The hosts of one group: <span class="text-foreground">{{ m.cluster || m.f.cluster }}</span></span>
          <Button type="button" variant="ghost" size="sm" @click="filter.set({ cluster: undefined })"><X /> All hosts</Button>
        </p>
      </div>
    </template>

    <Groups v-if="groups.length" :groups="groups" :to="to" :current="open" @more="read.more" />
    <p v-else-if="m?.of" class="text-sm text-muted-foreground" role="status">No host matches.</p>

    <template #pane><HostPane :key="open!" :host="open!" :back="back" /></template>
  </Split>
</template>
