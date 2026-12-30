<script setup lang="ts">
// One event as the ledger holds it, by its position. An event never changes, so it is read once.
import type { RouteLocationRaw } from 'vue-router'
import { Chip, Pane } from '@/components/ui/list'
import type { EventRead } from '@/lib/activity'
import { engPath, get } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import { stamp } from '@/lib/format'
import { useResource } from '@/lib/live'

const props = defineProps<{ id: string; back: RouteLocationRaw }>()
const { eng } = useEngagement()
const { data, error } = useResource(() => get<{ event: EventRead | null }>(`${engPath(eng)}/frags/event`, { id: props.id }))
</script>

<template>
  <Pane :title="data?.event?.kind ?? `Event ${id}`" :back="back" list="Events">
    <template v-if="data?.event" #meta>
      <Chip>{{ data.event.actor }}</Chip>
      <span v-if="data.event.scope_item" class="font-mono wrap-anywhere">{{ data.event.scope_item }}</span>
      <span :title="data.event.ts">{{ stamp(data.event.ts) }}</span>
      <span>#{{ data.event.seq }}</span>
    </template>
    <section v-if="error" class="text-sm text-bad">{{ error }}</section>
    <section v-else-if="!data" class="text-sm text-muted-foreground">Loading…</section>
    <section v-else-if="!data.event" class="text-sm text-muted-foreground">The ledger holds no event {{ id }}.</section>
    <section v-else><pre class="font-mono text-xs leading-relaxed wrap-anywhere whitespace-pre-wrap">{{ data.event.payload }}</pre></section>
  </Pane>
</template>
