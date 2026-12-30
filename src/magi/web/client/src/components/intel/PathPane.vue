<script setup lang="ts">
// One path into a goal: its links in order, from where an attacker starts.
import { computed } from 'vue'
import type { RouteLocationRaw } from 'vue-router'
import ChainHop from '@/components/intel/ChainHop.vue'
import { Button } from '@/components/ui/button'
import { Pane } from '@/components/ui/list'
import type { Chain } from '@/lib/activity'
import { pathId } from '@/lib/chain'
import { plural } from '@/lib/format'

const props = defineProps<{ id: string; chain: Chain; back: RouteLocationRaw }>()
defineEmits<{ graph: [node: string] }>()
const found = computed(() => {
  for (const goal of props.chain.paths.goals) {
    const path = goal.paths.find((p) => pathId(p) === props.id)
    if (path) return { goal, path }
  }
  return null
})
const text = (node: string) => props.chain.labels[node]?.text ?? node
/** The other spellings of the states on the path. */
const spellings = computed(() => (found.value?.path.nodes ?? []).flatMap((n) => props.chain.labels[n]?.aliases ?? []))
</script>

<template>
  <Pane :title="found ? text(found.goal.node) : 'A path'" :back="back" list="Paths">
    <template v-if="found" #meta><span>{{ plural(found.path.hops.length, 'link') }} from {{ text(found.path.nodes[0]!) }}</span></template>
    <section v-if="!found" class="text-sm text-muted-foreground">The chain holds this path no more.</section>
    <template v-else>
      <section v-for="(h, i) in found.path.hops" :key="i">
        <h3 class="mb-1.5 text-xs font-semibold text-muted-foreground">Link {{ i + 1 }}</h3>
        <ChainHop :from="text(found.path.nodes[i]!)" :to="text(found.path.nodes[i + 1]!)" :hop="h" />
      </section>
      <section class="space-y-2 text-[13px] text-muted-foreground">
        <p v-if="spellings.length">Also written: {{ spellings.join(' · ') }}</p>
        <Button type="button" variant="outline" size="sm" @click="$emit('graph', found.goal.node)">Show the goal in the graph</Button>
      </section>
    </template>
  </Pane>
</template>
