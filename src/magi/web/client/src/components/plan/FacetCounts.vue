<script setup lang="ts">
// A row's facets counted by state, those that owe first. Nothing is drawn for a row that holds none.
import { computed } from 'vue'
import { Chip } from '@/components/ui/list'
import { FACET_STATES, FACET_TONE, type FacetCounts } from '@/lib/plan'
import { word } from '@/lib/words'

const props = defineProps<{ counts: FacetCounts | undefined }>()
const held = computed(() => FACET_STATES.filter((s) => props.counts?.[s]))
</script>

<template>
  <ul v-if="held.length" class="flex flex-wrap items-center gap-1" aria-label="Facets">
    <li v-for="s in held" :key="s"><Chip :tone="FACET_TONE[s]">{{ counts?.[s] }} {{ word('facet-state', s) }}</Chip></li>
  </ul>
</template>
