<script setup lang="ts">
// Activity › Events: the ledger's raw events, newest first. `?scope_item=` takes any text and keeps the events that
// hold it. `?id=` is the ledger position of the open event.
import { computed, watch } from 'vue'
import EventPane from '@/components/activity/EventPane.vue'
import { FIELD, Lines, SearchBar, Split, type LineRow } from '@/components/ui/list'
import type { EventRow } from '@/lib/activity'
import { engPath, get } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import { stamp } from '@/lib/format'
import { useResource } from '@/lib/live'
import { useHistory } from '@/lib/paging'
import { useOpen, useQueryFilter } from '@/lib/queryFilter'

const { eng, follow } = useEngagement()
const filter = useQueryFilter(['kind', 'scope_item'], [])
const text = filter.bound('scope_item')
const asked = () => ({ kind: filter.value('kind'), scope_item: filter.value('scope_item') })
const { open, to, back } = useOpen()

const kinds = useResource(() => get<{ kinds: string[] }>(`${engPath(eng)}/tabs/activity`, { sub: 'events' }))
const events = useHistory<EventRow, { rows: EventRow[]; more: boolean }>((before) => get(`${engPath(eng)}/frags/events`, { ...asked(), before }))
watch(
  () => JSON.stringify(asked()),
  () => void events.restart(),
)
follow(events)
follow(kinds)

const lines = computed<LineRow[]>(() =>
  (events.data.value?.rows ?? []).map((e) => ({
    id: String(e.seq),
    name: `${e.kind} · ${e.summary}`,
    where: e.scope_item ?? '',
    dot: 'bg-muted-foreground',
    says: 'Event',
    chips: e.actor ? [{ text: e.actor, tone: 'muted' }] : [],
    end: stamp(e.ts).slice(5),
    mono: true,
  })),
)
</script>

<template>
  <Split :open="open">
    <template #above>
      <slot name="segments" />
      <p class="max-w-[80ch] text-[13px] text-muted-foreground">Everything the ledger recorded, newest first, in its own terms. A line opens the event whole.</p>
      <SearchBar v-model="text" noun="event" find="A target, or any text in it" :filtered="!!(filter.value('kind') || filter.value('scope_item'))" @clear="filter.clear()">
        <select aria-label="Kind" :class="[FIELD, 'w-56']" @change="filter.set({ kind: ($event.target as HTMLSelectElement).value })">
          <option value="" :selected="!filter.value('kind')">Any kind</option>
          <option v-for="k in kinds.data.value?.kinds ?? []" :key="k" :value="k" :selected="k === filter.value('kind')">{{ k }}</option>
        </select>
      </SearchBar>
      <p v-if="events.error.value" class="mb-3 text-sm text-bad">{{ events.error.value }}</p>
    </template>

    <Lines v-if="lines.length" :lines="lines" :to="to" :current="open" :more="events.data.value?.more ? 'Show older events' : undefined" @more="events.more" />
    <p v-else-if="!events.error.value" class="text-sm text-muted-foreground" role="status">{{ events.data.value ? 'No event matches.' : 'Reading the ledger…' }}</p>

    <template #pane><EventPane :id="open!" :key="open!" :back="back" /></template>
  </Split>
</template>
