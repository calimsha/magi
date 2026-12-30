<script setup lang="ts">
// One lead whole, or what the scout of a picked host met there that no lead names.
import { computed } from 'vue'
import { RouterLink, type RouteLocationRaw } from 'vue-router'
import ActionRow from '@/components/action/ActionRow.vue'
import { Chip, Fact, Facts, Pane, Prose } from '@/components/ui/list'
import { engPath, get } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import { findingPath, PICK_TONE, recordPath, type LeadRead } from '@/lib/findings'
import { useResource } from '@/lib/live'
import { targetPath } from '@/lib/targets'
import { word } from '@/lib/words'

const props = defineProps<{ id: string; back: RouteLocationRaw }>()
const { eng, frame, follow } = useEngagement()
const read = useResource(() => get<LeadRead>(`${engPath(eng)}/frags/lead`, { id: props.id }))
follow(read)

const l = computed(() => read.data.value?.lead)
const a = computed(() => read.data.value?.a ?? {})
const recorder = computed(() => {
  if (l.value?.met) return 'What the scout met on the host you picked, which no lead names'
  const by = l.value?.lead_by
  if (!by) return `The claim, accepted in ${l.value?.lead_from || 'another engagement'}`
  const who = by.source ? `the planner, from ${by.source}` : by.row === 'operator' ? 'you' : by.row
  return `The claim, recorded by ${who}${by.for_class ? `, for ${by.for_class}` : ''}`
})
</script>

<template>
  <Pane :title="l?.name ?? id" :back="back" list="Leads">
    <template v-if="l" #meta>
      <Chip v-if="l.state" :tone="PICK_TONE[l.state] ?? 'muted'">{{ word('pick', l.state) }}</Chip>
      <Chip v-else :tone="l.group === 'settle' ? 'you' : 'warn'">{{ word('lead-group', l.group) }}</Chip>
      <Chip v-if="l.lead_by?.picked">Picked by you</Chip>
      <Chip v-if="l.met">Met there</Chip>
      <span>{{ l.id }}</span>
    </template>
    <section v-if="read.error.value" class="text-sm text-bad">{{ read.error.value }}</section>
    <section v-else-if="!read.data.value" class="text-sm text-muted-foreground">Loading…</section>
    <section v-else-if="!l" class="text-sm text-muted-foreground">
      {{ id }} is no lead now. One that was proven is a finding under the same id:
      <RouterLink :to="findingPath(eng, id)" class="text-primary hover:underline">{{ id }}</RouterLink>.
    </section>
    <template v-if="l">
      <section class="space-y-3">
        <Prose :by="recorder" :text="l.title || l.name" whole />
        <Prose v-if="l.lead_by?.saw" by="What was seen" :text="l.lead_by.saw" whole />
      </section>
      <section v-if="Object.keys(a).length" aria-label="What you can do">
        <ActionRow :a="a" :on="{ lead: l.id }" @done="read.reload()" />
      </section>
      <section>
        <Facts>
          <Fact v-if="l.state" label="Stands">
            {{ word('pick', l.state) }}<template v-if="l.why">: {{ l.why }}</template>
            <RouterLink v-if="l.record && recordPath(eng, l.record)" :to="recordPath(eng, l.record)!" class="ml-1.5 text-primary hover:underline">{{ l.record }}</RouterLink>
          </Fact>
          <Fact label="Host"><span class="font-mono text-[13px]">{{ l.where }}</span></Fact>
          <Fact v-if="l.row" :label="l.state ? 'Worked on' : l.group === 'owed' ? 'Owed by' : 'From the list'">
            <RouterLink v-if="!frame.data.value?.archived" :to="targetPath(eng, l.row)" class="font-mono text-[13px] text-primary hover:underline">{{ l.row }}</RouterLink>
            <span v-else class="font-mono text-[13px]">{{ l.row }}</span>
          </Fact>
          <Fact v-else label="Owed by">no target</Fact>
          <Fact v-if="l.fix_site" label="Place"><code class="font-mono text-[13px]">{{ l.fix_site }}</code></Fact>
          <Fact v-if="l.lead_from" label="Rated there">{{ l.severity }}</Fact>
          <Fact v-if="l.root_cause" label="Root cause"><code class="font-mono text-[13px] text-code">{{ l.root_cause }}</code></Fact>
          <Fact v-if="l.preconditions?.length" label="Needs first">
            <p v-for="p in l.preconditions" :key="p">{{ p }}</p>
          </Fact>
        </Facts>
      </section>
    </template>
  </Pane>
</template>
