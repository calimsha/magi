<script setup lang="ts">
// One dead end whole: what was tried, why it is closed, and what opens or opened it again.
import { computed } from 'vue'
import { RouterLink, type RouteLocationRaw } from 'vue-router'
import ActionRow from '@/components/action/ActionRow.vue'
import { Chip, Fact, Facts, Pane, Prose } from '@/components/ui/list'
import { engPath, get } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import { deadEndChips, leadPath, recordPath, type DeadEndRead } from '@/lib/findings'
import { useResource } from '@/lib/live'
import { word } from '@/lib/words'

const props = defineProps<{ id: string; back: RouteLocationRaw }>()
const { eng, follow } = useEngagement()
const read = useResource(() => get<DeadEndRead>(`${engPath(eng)}/frags/dead_end`, { id: props.id }))
follow(read)
const d = computed(() => read.data.value?.dead_end)
/** The record that opened it again. */
const by = computed(() => (d.value?.state === 'refuted' ? d.value.refuted_by : d.value?.state === 'met' ? d.value.met_by : null))
</script>

<template>
  <Pane :title="d?.name ?? id" :back="back" list="Dead ends">
    <template v-if="d" #meta>
      <Chip v-for="c in deadEndChips(d)" :key="c.text" :tone="c.tone">{{ c.text }}</Chip>
      <span>{{ d.id }}</span>
    </template>
    <section v-if="read.error.value" class="text-sm text-bad">{{ read.error.value }}</section>
    <section v-else-if="!read.data.value" class="text-sm text-muted-foreground">Loading…</section>
    <section v-else-if="!d" class="text-sm text-muted-foreground">The ledger holds no dead end {{ id }}.</section>
    <template v-if="d">
      <section class="space-y-3">
        <Prose by="What was tried" :text="d.objective" />
        <Prose by="The failure that never changed" :text="d.failure_signature" />
        <Prose v-if="d.why" by="Why it is closed, in its recorder's words" :text="d.why" />
      </section>
      <section v-if="Object.keys(read.data.value!.a).length" aria-label="What you can do">
        <ActionRow :a="read.data.value!.a" :on="{ 'dead-end': d.id }" @done="read.reload()" />
      </section>
      <section>
        <Facts>
          <Fact label="State">
            {{ word('dead-end', d.state ?? '') }}<template v-if="by">
              by <RouterLink v-if="recordPath(eng, by)" :to="recordPath(eng, by)!" class="text-primary hover:underline">{{ by }}</RouterLink><template v-else>{{ by }}</template></template
            ><template v-if="d.state === 'lifted'">: {{ d.lifted_by }}</template>
          </Fact>
          <Fact v-if="d.unless.length" label="Opens again when">
            <p v-for="(u, i) in d.unless" :key="i">
              {{ i + 1 }}. {{ u.text }} <Chip>{{ word('wait', u.wait) }}</Chip>
              <span v-if="u.detail" class="ml-1.5 text-xs text-muted-foreground">{{ u.detail }}</span> <Chip v-if="d.met === i + 1" tone="ok">Met</Chip>
            </p>
          </Fact>
          <Fact label="Where"><span class="font-mono text-[13px]">{{ d.where }}</span></Fact>
          <Fact v-if="d.kind" label="Kind">{{ word('dead-end-kind', d.kind) }}{{ d.generalizes ? '; it holds on every target' : '' }}</Fact>
          <Fact v-if="d.severity" label="Would be rated">{{ word('severity', d.severity) }}</Fact>
          <Fact v-if="d.named.length" label="Answers">
            <template v-for="n in d.named" :key="n">
              <RouterLink v-if="n.startsWith('F-')" :to="leadPath(eng, n)" class="mr-2 text-primary hover:underline">{{ n }}</RouterLink>
              <span v-else class="mr-2">{{ n }}</span>
            </template>
          </Fact>
          <Fact v-if="d.created_by" label="Recorded by">{{ d.created_by }}</Fact>
        </Facts>
      </section>
    </template>
  </Pane>
</template>
