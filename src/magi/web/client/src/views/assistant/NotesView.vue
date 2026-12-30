<script setup lang="ts">
// The Notes tab: what the planner decided, a line each, then the standing orders and the planner's own notes, both
// folded. `?kind=` is the filter. "Since you last looked" is this browser's own mark, which moves as the page is read and
// holds for the visit.
import { ChevronRight } from '@lucide/vue'
import { useLocalStorage } from '@vueuse/core'
import { computed, reactive, ref, watch } from 'vue'
import { RouterLink, useRoute, useRouter } from 'vue-router'
import Action from '@/components/action/Action.vue'
import NamedValues from '@/components/assistant/NamedValues.vue'
import { Fold, More } from '@/components/ui/list'
import { notNow } from '@/lib/actions'
import { engPath, get } from '@/lib/api'
import { ago, moment } from '@/lib/assistant'
import { useEngagement } from '@/lib/engagement'
import { num } from '@/lib/format'
import { useResource } from '@/lib/live'
import { useHistory } from '@/lib/paging'
import { decisionWords, orderWords, type DecisionRow, type DecisionsRead, type PlanRead } from '@/lib/plan'
import { targetPath } from '@/lib/targets'
import { word } from '@/lib/words'

const { eng, follow, signals } = useEngagement()
const route = useRoute()
const router = useRouter()

const seen = useLocalStorage(`magi-notes-seen:${eng.type}/${eng.slug}`, 0)
const since = seen.value
const start = ref(since ? 'new' : 'all') // the filter the page opens with: all of them where nothing is new
const kind = computed(() => (typeof route.query.kind === 'string' ? route.query.kind : start.value))
const read = useHistory<DecisionRow, DecisionsRead>((before) => get(`${engPath(eng)}/frags/decisions`, { kind: kind.value, since, before }))
follow(read)
watch(kind, () => void read.restart())
const first = watch(read.data, (m) => {
  first.stop()
  if (!m?.new) start.value = 'all'
})
watch(read.data, (m) => (seen.value = Math.max(seen.value, m?.rows[0]?.seq ?? 0)))
const rows = computed(() => read.data.value?.rows ?? [])
const filters = computed(() => {
  const m = read.data.value
  const fresh = m && m.new >= 100 ? '100 or more' : `${m?.new ?? 0}`
  return [
    ...(since ? [{ key: 'new', label: `Since you last looked (${fresh})` }] : []),
    { key: 'all', label: 'Everything' },
    ...(m?.groups ?? []).map((g) => ({ key: g, label: word('decision-group', g) })),
  ]
})
const pick = (k: string) => void router.replace({ query: { ...route.query, kind: k } })
const opened = reactive(new Set<number>())
const press = (seq: number) => (opened.has(seq) ? opened.delete(seq) : opened.add(seq))
const time = (ts: string) => moment(ts).replace(/^Today /, '')

const plan = useResource(() => get<PlanRead>(`${engPath(eng)}/plan`))
watch(
  () => [signals.write, signals.run],
  () => void plan.reload(),
)
const orders = computed(() => (plan.data.value?.orders ?? []).filter((o) => o.status === 'active'))
const lifted = computed(() => (plan.data.value?.orders ?? []).length - orders.value.length)
const ordersSay = computed(() => {
  const own = orders.value.filter((o) => o.by === 'planner').length
  const n = [orders.value.length - own ? `${orders.value.length - own} yours` : '', own ? `${own} its own` : ''].filter(Boolean).join(', ')
  return `${n || 'None in force'}${lifted.value ? `, ${lifted.value} withdrawn` : ''}`
})
const lastOrder = computed(() => orders.value.at(-1))
const a = computed(() => plan.data.value?.a ?? {})
const showOrders = ref(route.hash === '#orders')

const picture = useResource(() => get<{ picture: { text: string; ts: string } | null; reads: string[] }>(`${engPath(eng)}/frags/picture`))
follow(picture)
const own = computed(() => picture.data.value?.picture)

const H2 = 'mt-6 mb-2 text-sm font-semibold text-muted-foreground'
</script>

<template>
  <div class="mx-auto max-w-7xl px-3 pt-4 pb-12 sm:px-6 lg:px-10">
    <h2 class="mb-2 text-sm font-semibold text-muted-foreground">What the planner decided</h2>
    <div class="mb-3 flex flex-wrap gap-2" role="group" aria-label="Which decisions">
      <button
        v-for="f in filters"
        :key="f.key"
        type="button"
        :aria-pressed="f.key === kind"
        :class="[
          'rounded-full border px-3 py-1 text-[13px] focus-visible:outline-2 focus-visible:outline-ring max-sm:min-h-9',
          f.key === kind ? 'border-accent bg-accent text-accent-foreground' : 'border-border text-muted-foreground hover:text-foreground',
        ]"
        @click="pick(f.key)"
      >
        {{ f.label }}
      </button>
    </div>
    <p v-if="read.error.value" class="mb-3 text-sm text-bad">{{ read.error.value }}</p>
    <div v-if="rows.length" class="overflow-clip rounded-lg border border-border bg-card">
      <ul class="divide-y divide-border">
        <li v-for="r in rows" :key="r.seq">
          <button
            type="button"
            :aria-expanded="opened.has(r.seq)"
            class="grid w-full grid-cols-[14px_minmax(0,1fr)_auto] items-baseline gap-x-2.5 gap-y-0.5 px-3 py-2.5 text-left text-sm hover:bg-muted/55 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring lg:grid-cols-[14px_84px_180px_minmax(0,190px)_minmax(0,1fr)]"
            @click="press(r.seq)"
          >
            <ChevronRight :class="['size-3.5 self-center text-muted-foreground max-lg:self-start max-lg:mt-1', opened.has(r.seq) && 'rotate-90']" />
            <span class="text-xs text-muted-foreground tabular-nums max-lg:order-3" :title="r.ts">{{ time(r.ts) }}</span>
            <span class="min-w-0 text-muted-foreground max-lg:order-2 max-lg:font-medium max-lg:text-foreground">{{ word('did', r.did) }}</span>
            <span class="min-w-0 truncate max-lg:order-4 max-lg:col-span-2 max-lg:col-start-2" :title="r.target">{{ r.target || 'The whole run' }}</span>
            <span class="min-w-0 text-foreground/85 max-lg:order-5 max-lg:col-span-2 max-lg:col-start-2 max-lg:line-clamp-2 lg:truncate">{{ decisionWords(r) }}</span>
          </button>
          <div v-if="opened.has(r.seq)" class="max-w-[90ch] px-3 pt-1 pb-4 pl-9 lg:pl-[118px]">
            <NamedValues :values="r.says" />
            <p v-if="!r.says.length" class="text-sm text-muted-foreground">It gave no reason: what stood before goes on.</p>
            <RouterLink v-if="r.row" :to="targetPath(eng, r.row)" class="mt-2 inline-block text-[13px] text-primary hover:underline">Open the target</RouterLink>
          </div>
        </li>
      </ul>
      <More v-if="read.data.value?.more" @press="read.more">Show older decisions</More>
    </div>
    <p v-else-if="read.data.value" class="text-sm text-muted-foreground" role="status">
      {{ kind === 'new' ? 'Nothing since you last looked.' : 'The planner decided nothing of the kind yet.' }}
    </p>
    <p v-else-if="!read.error.value" class="text-sm text-muted-foreground">Loading…</p>

    <h2 id="orders" :class="H2">Standing orders it follows</h2>
    <p v-if="plan.error.value" class="mb-2 text-sm text-bad">{{ plan.error.value }}</p>
    <Fold v-if="plan.data.value" v-model:open="showOrders" :says="ordersSay" :end="lastOrder && `Last one ${moment(lastOrder.ts)}`">
      <ul v-if="orders.length" class="mb-3 divide-y divide-border text-sm">
        <li v-for="o in orders" :key="o.id" class="flex items-start gap-3 py-2 first:pt-0">
          <span class="min-w-0 flex-1 wrap-anywhere">
            {{ o.text }} <span class="text-[13px] text-muted-foreground">{{ o.id }}, {{ orderWords(o) }}, {{ ago(o.ts) }}</span>
          </span>
          <Action v-if="a['order-withdraw'] && !notNow(a['order-withdraw'], 'order', o.id)" :action="a['order-withdraw']" :given="{ order: o.id }" @done="plan.reload()">Withdraw</Action>
        </li>
      </ul>
      <Action v-if="a.order?.available" :action="a.order" :given="{}" @done="plan.reload()" />
      <p v-else-if="a.order" class="text-[13px] text-muted-foreground">{{ a.order.label }}: {{ a.order.reason }}</p>
    </Fold>

    <h2 :class="H2">Its own notes</h2>
    <p v-if="picture.error.value" class="mb-2 text-sm text-bad">{{ picture.error.value }}</p>
    <Fold v-if="own" says="Written for itself, in its own shorthand" :end="`${num(own.text.length)} characters, ${ago(own.ts)}`">
      <p class="max-w-[90ch] text-sm leading-relaxed wrap-anywhere whitespace-pre-wrap">{{ own.text }}</p>
      <Action v-if="a['picture-reset']?.available" :action="a['picture-reset']" :given="{}" class="mt-3" @done="picture.reload()" />
    </Fold>
    <p v-else-if="picture.data.value" class="text-sm text-muted-foreground">
      It wrote none yet.
      <Action v-if="a['picture-reset']?.available" :action="a['picture-reset']" :given="{}" class="ml-2" @done="picture.reload()" />
    </p>
  </div>
</template>
