<script setup lang="ts">
// The planner's work in two lines, what is open and what waits, that open onto the whole. Under it stand the standing
// orders in force and the operator's own actions on the plan.
import { ChevronRight } from '@lucide/vue'
import { computed, ref, watch } from 'vue'
import { RouterLink } from 'vue-router'
import Action from '@/components/action/Action.vue'
import FacetCounts from '@/components/plan/FacetCounts.vue'
import { notNow } from '@/lib/actions'
import { engPath, get } from '@/lib/api'
import { ago } from '@/lib/assistant'
import { useEngagement } from '@/lib/engagement'
import { capital, plural } from '@/lib/format'
import { useResource } from '@/lib/live'
import { countsWords, orderWords, startWords, steerCounts, type PlanRead } from '@/lib/plan'
import { targetPath } from '@/lib/targets'
import { word } from '@/lib/words'

const { eng, signals } = useEngagement()
const res = useResource(() => get<PlanRead>(`${engPath(eng)}/plan`))
watch(() => [signals.write, signals.run], () => void res.reload())

const p = computed(() => res.data.value)
const origins = computed(() =>
  Object.entries(p.value?.tally.origin ?? {})
    .map(([o, n]) => `${word('facet-origin', o)} (${n})`)
    .join(', '),
)
const orders = computed(() => (p.value?.orders ?? []).filter((o) => o.status === 'active'))
const lifted = computed(() => (p.value?.orders ?? []).length - orders.value.length)
const steers = computed(() => (p.value?.steers.shown ?? []).filter((s) => s.standing === 'waiting' || s.standing === 'carried').slice(0, 4))
const starts = computed(() => Object.entries(p.value?.starts ?? {}))
const open = ref(false)
const owed = computed(() => {
  const v = p.value
  return v?.tally.facets ? `${plural(v.tally.facets, 'question')} on the targets: ${countsWords(v.tally.state, ', ')}.` : 'No question on a target yet.'
})
const RANKED = 6
const ranked = computed(() => {
  const r = p.value?.rank
  if (!r) return ''
  const names = r.ids.slice(0, RANKED).map((id) => r.names[id] ?? id)
  return names.join(' › ') + (r.ids.length > RANKED ? ` and ${r.ids.length - RANKED} more` : '')
})
const waits = computed(() => {
  const v = p.value
  if (!v) return ''
  const steered = steerCounts(v.steers.counts, ', ')
  const parts = [
    v.awaiting.length && `${plural(v.awaiting.length, 'target')} waiting for the planner to read the last report`,
    v.rank && v.directs.rank && 'the planner orders the open questions',
    steered && `steers: ${steered}`,
    starts.value.length && `${plural(starts.value.length, 'session')} at work`,
  ]
  return parts.filter(Boolean).join(' · ') || 'Nothing waits for the planner.'
})

// ---- what the operator does here; what is not possible now says why
const own = computed(() => Object.values(p.value?.a ?? {}).filter((x) => !Object.keys(x.on).length))
const off = computed(() => own.value.filter((x) => !x.available))
const HEAD = 'text-xs text-muted-foreground'
const LINK = 'font-mono text-xs hover:text-primary'
</script>

<template>
  <section v-if="p" class="space-y-2 rounded-lg border border-border bg-card px-3 py-2 text-sm" aria-label="The planner's work">
    <button
      type="button"
      class="grid w-full grid-cols-[14px_minmax(0,1fr)] items-start gap-x-2.5 text-left focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
      :aria-expanded="open"
      @click="open = !open"
    >
      <ChevronRight :class="['mt-[3px] size-3.5 text-muted-foreground', open && 'rotate-90']" />
      <span class="min-w-0">
        <span class="block truncate" :title="owed"><b class="font-semibold">The plan.</b> {{ owed }}</span>
        <span class="block truncate text-muted-foreground" :title="waits">{{ capital(waits) }}</span>
      </span>
    </button>
    <div v-if="open" class="space-y-4 border-t border-border pt-3 pl-6">
      <div v-if="p.tally.facets" class="space-y-1.5">
        <FacetCounts :counts="p.tally.state" />
        <p :class="HEAD">Where they come from: {{ origins }}</p>
        <ul v-if="p.owing.length" class="space-y-1 pt-1">
          <li v-for="r in p.owing" :key="r.si" class="flex flex-wrap items-baseline gap-x-2">
            <RouterLink :to="targetPath(eng, r.si)" :class="LINK">{{ r.si }}</RouterLink>
            <span :class="HEAD">{{ countsWords(r.counts, ', ') }}</span>
          </li>
        </ul>
        <p v-if="p.rank" class="pt-1 text-[13px]">
          <span class="text-muted-foreground">The order the planner gives the open questions<template v-if="!p.directs.rank">, not in use since the settings do not let it set one</template>:</span>
          {{ ranked }}<template v-if="p.rank.reason">. {{ capital(p.rank.reason) }}</template>
        </p>
      </div>

      <div v-if="p.awaiting.length" class="space-y-1">
        <div :class="HEAD">Waiting for the planner to read the last report</div>
        <ul class="flex flex-wrap gap-x-3 gap-y-0.5">
          <li v-for="si in p.awaiting" :key="si"><RouterLink :to="targetPath(eng, si)" :class="LINK">{{ si }}</RouterLink></li>
        </ul>
      </div>

      <div v-if="starts.length" class="space-y-1">
        <div :class="HEAD">Why each session at work was started</div>
        <ul class="space-y-0.5">
          <li v-for="[si, s] in starts" :key="si" class="text-[13px]">
            <RouterLink :to="targetPath(eng, si)" :class="LINK">{{ si }}</RouterLink> <span class="text-muted-foreground">{{ startWords(s) }}</span>
          </li>
        </ul>
      </div>

      <div v-if="Object.keys(p.steers.counts).length" class="space-y-1">
        <div :class="HEAD">Steers: {{ steerCounts(p.steers.counts, ', ') }}</div>
        <ul v-if="steers.length" class="space-y-0.5">
          <li v-for="s in steers" :key="s.n" class="text-[13px] break-words">
            {{ s.text }}
            <span class="text-muted-foreground">{{ s.by === 'operator' ? 'yours' : `the ${s.by}'s` }}, {{ s.row === '*' ? 'every target' : s.row }}, {{ word('steer', s.standing) }}</span>
          </li>
        </ul>
      </div>
    </div>

    <div class="space-y-1.5 border-t border-border pt-2 pl-6">
      <h2 :class="HEAD">Standing orders: {{ orders.length || 'none' }} in force<template v-if="lifted">, {{ lifted }} withdrawn</template></h2>
      <ul v-if="orders.length" class="divide-y divide-border">
        <li v-for="o in orders" :key="o.id" class="flex items-start gap-3 py-1.5">
          <span class="min-w-0 flex-1 wrap-anywhere">
            {{ o.text }} <span class="text-[13px] text-muted-foreground">{{ o.id }}, {{ orderWords(o) }}, {{ ago(o.ts) }}</span>
          </span>
          <Action v-if="p.a['order-withdraw'] && !notNow(p.a['order-withdraw'], 'order', o.id)" :action="p.a['order-withdraw']" :given="{ order: o.id }" @done="res.reload()">Withdraw</Action>
        </li>
      </ul>
      <div v-if="own.length" class="flex flex-wrap items-center gap-1.5">
        <Action v-for="x in own.filter((a) => a.available)" :key="x.slug" :action="x" :given="{}" @done="res.reload()" />
        <details v-if="off.length" class="text-[13px] text-muted-foreground">
          <summary class="cursor-pointer px-1 hover:text-foreground">Not possible now: {{ off.length }}</summary>
          <p v-for="x in off" :key="x.slug" class="px-1">{{ x.label }}: {{ x.reason }}</p>
        </details>
      </div>
    </div>
  </section>
</template>
