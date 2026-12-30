<script setup lang="ts">
// The findings, the leads or the dead ends as one list in groups. The filter lives in the URL (`?q=`, and `?status=`
// for the findings).
import { computed, watch } from 'vue'
import type { RouteLocationRaw } from 'vue-router'
import Action from '@/components/action/Action.vue'
import DeadEndPane from '@/components/findings/DeadEndPane.vue'
import FindingPane from '@/components/findings/FindingPane.vue'
import LeadPane from '@/components/findings/LeadPane.vue'
import { Groups, SearchBar, Split, type ChipText, type LineGroup } from '@/components/ui/list'
import { engPath, get } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import {
  deadEndChips,
  findingChips,
  GROUP_DOT,
  leadChips,
  SEV_BAR,
  STATUS_CHIPS,
  type DeadEndLine,
  type FindingLine,
  type FindingsList,
  type LeadLine,
} from '@/lib/findings'
import { plural } from '@/lib/format'
import { useGrouped, type Grouped } from '@/lib/grouped'
import { listOf, useQueryFilter } from '@/lib/queryFilter'
import type { Availability } from '@/lib/types'
import { word, type Vocabulary } from '@/lib/words'

const props = defineProps<{ part: string; base: string; open: string | null }>()

type Row = FindingLine | LeadLine | DeadEndLine
/** The lists by their segment. `folded`: the groups that owe nothing, which start closed. */
const LISTS: Record<
  string,
  { noun: string; vocabulary: Vocabulary; folded: string[]; find: string; hint?: string; pane: typeof LeadPane; chips: (row: Row) => ChipText[] }
> = {
  findings: { noun: 'finding', vocabulary: 'severity', folded: [], find: 'Text, host, CIDR or CVE', pane: FindingPane, chips: (r) => findingChips(r as FindingLine) },
  leads: {
    noun: 'lead',
    vocabulary: 'lead-group',
    folded: ['held', 'closed'],
    find: 'Text, host or CIDR',
    hint: 'A lead is a claim whose proof is still owed. It is no finding, and in no count of them, until this run proves it. What a scout met on a host you picked, with no lead that names it, stands among them.',
    pane: LeadPane,
    chips: (r) => leadChips(r as LeadLine),
  },
  'dead-ends': {
    noun: 'dead end',
    vocabulary: 'dead-end-group',
    folded: ['settled'],
    find: 'Text, host or CIDR',
    hint: 'What was tried and did not work, which no session tries again while it stands.',
    pane: DeadEndPane,
    chips: (r) => deadEndChips(r as DeadEndLine),
  },
}
const list = LISTS[props.part]!

const { eng, follow } = useEngagement()
const filter = useQueryFilter(['q', 'status'], [])
const text = filter.bound('q')
const statuses = computed(() => listOf(filter.value('status')))
const filtered = computed(() => !!filter.value('q') || !!statuses.value.length)

const read = useGrouped<Row, Grouped<Row> & Partial<FindingsList> & { a?: Record<string, Availability> }>((asked) =>
  get(`${engPath(eng)}/tabs/findings`, { sub: props.part, q: filter.value('q'), status: filter.value('status'), ...asked }),
)
follow(read)
watch(
  () => [filter.value('q'), filter.value('status')],
  () => void read.restart(),
)

const m = computed(() => read.data.value)
const groups = computed<LineGroup[]>(() =>
  (m.value?.groups ?? []).map((g) => {
    const label = word(list.vocabulary, g.key)
    const dot = (props.part === 'findings' ? SEV_BAR : GROUP_DOT)[g.key] ?? 'bg-muted-foreground'
    return {
      key: g.key,
      label,
      total: g.total,
      of: m.value!.tally[g.key] ?? g.total,
      left: g.left,
      open: filtered.value || !list.folded.includes(g.key),
      lines: g.rows.map((r) => ({ id: r.id, name: r.name, where: r.where, dot, says: label, chips: list.chips(r) })),
    }
  }),
)

const sentence = computed(() => {
  const x = m.value
  if (!x) return ''
  if (!x.of) return `No ${list.noun} yet.`
  const parts = Object.entries(x.tally).map(([key, n]) => `${n} ${word(list.vocabulary, key).toLowerCase()}`)
  return `${plural(x.of, list.noun)}: ${parts.join(', ')}.`
})
/** Where the findings' reviews and proofs stand. */
const reviewed = computed(() => {
  const { reviews: r, demonstrated } = m.value ?? {}
  if (!r || !m.value?.of) return ''
  const parts = [
    r.accept ? `${r.accept} accepted, ${demonstrated} of them demonstrated` : 'None accepted yet',
    r.pending ? `${r.pending} awaiting review` : '',
    r.revise ? `${r.revise} sent back` : '',
    r.reject ? `${r.reject} rejected` : '',
  ]
  return `${parts.filter(Boolean).join('; ')}.`
})

const to = (id: string): RouteLocationRaw => ({ path: `${props.base}/${encodeURIComponent(id)}`, query: filter.route.query })
const back = computed<RouteLocationRaw>(() => ({ path: props.base, query: filter.route.query }))

function toggle(value: string) {
  const next = statuses.value.includes(value) ? statuses.value.filter((x) => x !== value) : [...statuses.value, value]
  filter.set({ status: next.join(',') || undefined })
}
</script>

<template>
  <Split :open="open">
    <template #above>
      <slot name="segments" />
      <p v-if="read.error.value" class="mb-3 text-sm text-bad">{{ read.error.value }}</p>
      <p v-if="m" class="max-w-[80ch] text-sm"><b class="font-semibold">{{ sentence }}</b> {{ reviewed }}</p>
      <p v-else-if="!read.error.value" class="text-sm text-muted-foreground">Loading…</p>
      <p v-if="list.hint" class="mt-1 max-w-[80ch] text-[13px] text-muted-foreground">{{ list.hint }}</p>
      <div v-if="Object.keys(m?.a ?? {}).length" class="mt-2 flex flex-wrap gap-1.5">
        <Action v-for="x in m!.a" :key="x.slug" :action="x" :given="{}" @done="read.reload()" />
      </div>
      <SearchBar v-if="m?.of" v-model="text" :noun="list.noun" :find="list.find" :total="m.total" :of="m.of" :filtered="filtered" @clear="filter.clear()">
        <div v-if="m.status" role="group" aria-label="Review" class="flex max-w-full gap-1.5 overflow-x-auto [scrollbar-width:none]">
          <button
            v-for="s in STATUS_CHIPS"
            :key="s.value"
            type="button"
            :aria-pressed="statuses.includes(s.value)"
            :class="[
              'inline-flex h-9 shrink-0 items-center gap-1.5 rounded-full border px-2.5 text-[13px] focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring sm:h-7',
              statuses.includes(s.value) ? 'border-primary bg-accent text-foreground' : 'border-border bg-card text-muted-foreground hover:text-foreground',
            ]"
            @click="toggle(s.value)"
          >
            {{ s.text }} <span class="tabular-nums">{{ m.status[s.value] ?? 0 }}</span>
          </button>
        </div>
      </SearchBar>
    </template>

    <Groups v-if="groups.length" :groups="groups" :to="to" :current="open" @more="read.more" />
    <p v-else-if="m?.of" class="text-sm text-muted-foreground" role="status">No {{ list.noun }} matches.</p>

    <template #pane><component :is="list.pane" :id="open!" :key="open!" :back="back" /></template>
  </Split>
</template>
