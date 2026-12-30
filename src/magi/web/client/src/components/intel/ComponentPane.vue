<script setup lang="ts">
// One component of the map whole, by its path: its entry points and its facts.
import { computed } from 'vue'
import type { RouteLocationRaw } from 'vue-router'
import FactList from '@/components/intel/FactList.vue'
import { Chip, Pane } from '@/components/ui/list'
import type { Component } from '@/lib/activity'
import { engPath, get } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import { useResource } from '@/lib/live'

const props = defineProps<{ id: string; back: RouteLocationRaw }>()
const { eng, follow } = useEngagement()
const read = useResource(() => get<{ component: Component | null }>(`${engPath(eng)}/frags/component`, { id: props.id }))
follow(read)
const c = computed(() => read.data.value?.component)
</script>

<template>
  <Pane :title="id" :back="back" list="Components">
    <template v-if="c" #meta>
      <span>{{ [c.language, c.kind].filter(Boolean).join(' ') }}</span>
      <Chip v-for="t in c.tags" :key="t">{{ t }}</Chip>
    </template>
    <section v-if="read.error.value" class="text-sm text-bad">{{ read.error.value }}</section>
    <section v-else-if="!read.data.value" class="text-sm text-muted-foreground">Loading…</section>
    <section v-else-if="!c" class="text-sm text-muted-foreground">The map holds no component {{ id }}.</section>
    <template v-if="c">
      <section v-if="c.entrypoints.length">
        <h3 class="mb-1.5 text-xs font-semibold text-muted-foreground">Entry points · {{ c.entrypoints.length }}</h3>
        <ul class="divide-y divide-border rounded-md border border-border text-sm">
          <li v-for="(e, i) in c.entrypoints" :key="`${e.name}-${i}`" class="px-3 py-1.5 wrap-anywhere">
            {{ e.name }} <code class="ml-1 font-mono text-[13px] text-code">{{ e.ref }}</code>
            <p class="text-xs text-muted-foreground">login: {{ e.auth || 'not known' }}<template v-if="e.notes"> · {{ e.notes }}</template></p>
          </li>
        </ul>
      </section>
      <section v-if="c.fact_groups.length"><FactList :groups="c.fact_groups" :total="c.facts.length" /></section>
      <section v-if="!c.entrypoints.length && !c.fact_groups.length" class="text-sm text-muted-foreground">Nothing more is recorded of it.</section>
    </template>
  </Pane>
</template>
