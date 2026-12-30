<script setup lang="ts">
// The facets of target `si` by state, those that owe first, each with the rulings it takes now. The closed ones start
// folded.
import { ChevronRight } from '@lucide/vue'
import { computed } from 'vue'
import ActionRow from '@/components/action/ActionRow.vue'
import { Chip, Prose } from '@/components/ui/list'
import { closerWords, FACET_STATES, FACET_TONE, openedWords, rulingWords, type Facet, type FacetState, type RankRead } from '@/lib/plan'
import type { Availability } from '@/lib/types'
import { word } from '@/lib/words'

const props = defineProps<{
  facets: Facet[]
  fcap: number // the tries a facet may take
  rank: RankRead | null
  a: Record<string, Availability>
  si: string
}>()
defineEmits<{ done: [] }>()
const groups = computed(() =>
  FACET_STATES.map((state) => ({ state, rows: props.facets.filter((f) => f.state === state) })).filter((g) => g.rows.length),
)
const open = (state: FacetState) => state !== 'closed'
/** Whether the claim says no more than the name. */
const named = (f: Facet) => f.claim?.replace(/\.$/, '').toLowerCase() === f.name.toLowerCase()
const answer = (f: Facet) => (Array.isArray(f.answer?.value) ? f.answer.value.join(', ') || 'none' : f.answer?.value)
</script>

<template>
  <div class="space-y-3">
    <p v-if="rank" class="text-xs text-muted-foreground">
      The planner's rank ({{ rank.ts }}): {{ rank.ids.join(' › ') }}<template v-if="rank.reason"> — {{ rank.reason }}</template>
    </p>
    <details v-for="g in groups" :key="g.state" :open="open(g.state)" class="group">
      <summary class="flex cursor-pointer list-none items-center gap-1.5 text-xs text-muted-foreground hover:text-foreground">
        <ChevronRight class="size-3.5 transition-transform group-open:rotate-90" />
        <Chip :tone="FACET_TONE[g.state]">{{ word('facet-state', g.state) }}</Chip>
        {{ g.rows.length }}
      </summary>
      <ul class="mt-2 space-y-2.5">
        <li v-for="f in g.rows" :key="f.id" class="min-w-0 text-sm" :data-facet="f.id">
          <div class="flex flex-wrap items-baseline gap-x-2">
            <span class="min-w-0 font-medium wrap-anywhere">{{ f.name }}</span>
            <span v-if="f.subject?.key" class="font-mono text-xs break-all">{{ f.subject.label }}</span>
            <span class="font-mono text-xs text-faint">{{ f.id }}</span>
            <span v-if="f.rank" class="text-xs text-primary" title="Its place in the planner's rank">rank {{ f.rank }}</span>
            <span v-if="f.pursued" class="text-xs text-ok" title="A queued or running stage names it">a stage works it</span>
          </div>
          <div class="text-xs text-faint">{{ openedWords(f) }} · {{ closerWords(f, fcap) }}</div>
          <p v-if="f.ruling" class="mt-0.5 text-xs text-foreground/85">{{ rulingWords(f.ruling) }}</p>
          <p v-if="f.said && f.state === 'waiting'" class="mt-0.5 text-xs text-warn">
            Said not to apply ({{ f.said.why }}), waits for a ruling: {{ f.said.reason }}
          </p>
          <p v-if="f.waits" class="mt-0.5 text-xs text-foreground/85">It {{ f.waits }}</p>
          <p v-if="f.refused" class="mt-0.5 text-xs text-foreground/85">Its "does not apply" was refused: {{ f.refused }}</p>
          <p v-if="f.answer" class="mt-0.5 text-xs text-muted-foreground">
            Answered: <span class="font-mono">{{ answer(f) }}</span> <span class="text-faint">({{ f.answer.evidence }})</span>
          </p>
          <Prose v-if="f.claim && !named(f)" :text="f.claim" class="mt-0.5 text-muted-foreground" />
          <p v-if="f.site" class="font-mono text-xs text-faint">{{ f.site }}</p>
          <ActionRow :a="a" :on="{ facet: f.id }" :target="si" bare class="mt-1" @done="$emit('done')" />
        </li>
      </ul>
    </details>
  </div>
</template>
