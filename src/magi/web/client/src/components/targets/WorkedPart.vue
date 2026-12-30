<script setup lang="ts">
// The coverage rows: the targets, each with the rows under it, and the hosts the operator picked, which are no targets.
// The filter lives in the URL (`?q=&state=&sort=`).
import { computed, watch } from 'vue'
import { useRouter, type RouteLocationRaw } from 'vue-router'
import Action from '@/components/action/Action.vue'
import PlanPanel from '@/components/plan/PlanPanel.vue'
import TargetPane from '@/components/targets/TargetPane.vue'
import { FIELD, Groups, SearchBar, Split, type LineGroup } from '@/components/ui/list'
import { notNow } from '@/lib/actions'
import { engPath, get } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import { plural } from '@/lib/format'
import { useGrouped } from '@/lib/grouped'
import { useQueryFilter } from '@/lib/queryFilter'
import { targetChips, targetDot, targetFigures, targetPath, type TargetLine, type TargetsList } from '@/lib/targets'
import { word } from '@/lib/words'

const props = defineProps<{ open: string | null }>()
const { eng, signals, follow } = useEngagement()
const router = useRouter()
const filter = useQueryFilter(['q', 'state', 'sort'], [])
const text = filter.bound('q')
const asked = () => ({ q: filter.value('q'), state: filter.value('state'), sort: filter.value('sort') })
const filtered = computed(() => !!(filter.value('q') || filter.value('state')))

const read = useGrouped<TargetLine, TargetsList>((page) => get(`${engPath(eng)}/targets`, { ...asked(), ...page }))
follow(read)
watch(
  () => signals.run,
  () => void read.reload(),
)
watch(asked, (now, was) => JSON.stringify(now) !== JSON.stringify(was) && void read.restart())
const m = computed(() => read.data.value)

const LABEL: Record<string, string> = { targets: 'Targets', picked: 'Hosts you picked, which are no target' }
const groups = computed<LineGroup[]>(() =>
  (m.value?.groups ?? []).map((g) => ({
    key: g.key,
    label: LABEL[g.key] ?? g.key,
    note: g.key === 'picked' && !filtered.value ? picked.value : undefined,
    total: g.total,
    of: m.value!.tally[g.key] ?? g.total,
    left: g.left,
    open: filtered.value || g.key === 'targets',
    lines: g.rows.map((l) => ({
      id: l.id,
      name: l.name,
      where: targetFigures(l),
      ...targetDot(l),
      chips: targetChips(l),
      end: '',
      mono: true,
      under: !!l.parent,
    })),
  })),
)
const picked = computed(() =>
  Object.entries(m.value?.picks ?? {})
    .sort((a, b) => b[1] - a[1])
    .map(([state, n]) => `${n} ${word('pick', state).toLowerCase()}`)
    .join(', '),
)
const sentence = computed(() => {
  const x = m.value
  if (!x) return ''
  if (!x.of) return 'No targets yet: the first run makes them from the scope.'
  const under = x.under ? `, with ${plural(x.under, 'row')} under ${x.targets === 1 ? 'it' : 'them'}` : ''
  return `${plural(x.targets, 'target')}${under}: ${x.covered} covered${x.held ? `, ${x.held} on hold` : ''}.`
})
// the statuses the rows are in; the filter's own stays listed when no row is in it now
const states = computed(() => {
  const now = filter.value('state')
  const have = m.value?.states ?? []
  return now && now !== 'owes' && !have.includes(now) ? [now, ...have] : have
})

// an engagement's only target opens with the page, and once closed it stays closed
const arrived = watch(m, (x) => {
  if (!x) return
  arrived.stop()
  const only = x.of === 1 ? x.groups[0]?.rows[0] : undefined
  if (only && !props.open) void router.replace(to(only.id))
})

const to = (id: string): RouteLocationRaw => ({ path: targetPath(eng, id), query: filter.route.query })
const back = computed<RouteLocationRaw>(() => ({ path: targetPath(eng), query: filter.route.query }))
</script>

<template>
  <Split :open="open">
    <template #above>
      <slot name="segments" />
      <p v-if="read.error.value" class="mb-3 text-sm text-bad">{{ read.error.value }}</p>
      <p v-if="m" class="max-w-[80ch] text-sm font-semibold">{{ sentence }}</p>
      <p v-else-if="!read.error.value" class="text-sm text-muted-foreground">Loading…</p>
      <p class="mt-1 max-w-[80ch] text-[13px] text-muted-foreground">What the run works, and how far each is.</p>
      <PlanPanel class="mt-3" />
      <SearchBar v-if="m?.of" v-model="text" noun="target" find="Host, CIDR or lead" :total="m.total" :of="m.of" :filtered="filtered" @clear="filter.clear()">
        <select aria-label="State" :class="FIELD" @change="filter.set({ state: ($event.target as HTMLSelectElement).value })">
          <option value="" :selected="!filter.value('state')">Any state</option>
          <option value="owes" :selected="filter.value('state') === 'owes'">Owes work</option>
          <option v-for="s in states" :key="s" :value="s" :selected="s === filter.value('state')">{{ word('row-status', s) }}</option>
        </select>
        <select aria-label="Sort" :class="FIELD" @change="filter.set({ sort: ($event.target as HTMLSelectElement).value })">
          <option v-for="(label, k) in m.sorts" :key="k" :value="k" :selected="k === (filter.value('sort') ?? '')">Sort: {{ label }}</option>
        </select>
        <Action v-if="m.a.steer && !notNow(m.a.steer, 'row', '*')" :action="m.a.steer" :given="{ target: '*' }">
          Steer all sessions ({{ m.live_handlers }} at work)</Action
        >
      </SearchBar>
    </template>

    <Groups v-if="groups.length" :groups="groups" :to="to" :current="open" @more="read.more" />
    <p v-else-if="m?.of" class="text-sm text-muted-foreground" role="status">No target matches.</p>

    <template #pane><TargetPane :key="open!" :si="open!" :back="back" @changed="read.reload()" /></template>
  </Split>
</template>
