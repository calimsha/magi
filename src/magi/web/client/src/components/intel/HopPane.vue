<script setup lang="ts">
// One link of the chain as recorded, by its place in the ledger's list of links.
import type { RouteLocationRaw } from 'vue-router'
import ChainHop from '@/components/intel/ChainHop.vue'
import { Pane } from '@/components/ui/list'
import type { HopLine } from '@/lib/activity'
import { engPath, get } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import { useResource } from '@/lib/live'

const props = defineProps<{ id: string; back: RouteLocationRaw }>()
const { eng, follow } = useEngagement()
const read = useResource(() => get<{ hop: HopLine | null }>(`${engPath(eng)}/frags/hop`, { id: props.id }))
follow(read)
const { data, error } = read
</script>

<template>
  <Pane :title="`Link ${id}`" :back="back" list="Links">
    <section v-if="error" class="text-sm text-bad">{{ error }}</section>
    <section v-else-if="!data" class="text-sm text-muted-foreground">Loading…</section>
    <section v-else-if="!data.hop" class="text-sm text-muted-foreground">The ledger holds no link {{ id }}.</section>
    <section v-else><ChainHop :from="data.hop.from" :to="data.hop.to" :hop="data.hop" /></section>
  </Pane>
</template>
