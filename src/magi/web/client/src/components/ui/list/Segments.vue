<script setup lang="ts">
// The views of a page as one segmented control, each a link to its own route or to the page's under `?sub=`, which the
// first view leaves out. A link that is not the current one says so (`aria-current`), since the router would mark every
// link of the same path as current.
import { RouterLink } from 'vue-router'
import type { Segment } from '.'

withDefaults(defineProps<{ subs: Segment[]; current: string; counts?: Partial<Record<string, number>>; says?: string }>(), { says: 'Sections' })
</script>

<template>
  <nav class="inline-flex flex-wrap items-center gap-1 rounded-lg border border-border bg-card p-1" :aria-label="says">
    <RouterLink
      v-for="(s, i) in subs"
      :key="s.key"
      :to="s.to ?? { query: i === 0 ? {} : { sub: s.key } }"
      :aria-current="s.key === current ? 'page' : 'false'"
      :class="[
        'inline-flex items-center gap-1.5 rounded-md px-3 py-1 text-sm focus-visible:outline-2 focus-visible:outline-ring',
        s.key === current ? 'bg-accent font-medium text-accent-foreground' : 'text-muted-foreground hover:bg-muted hover:text-foreground',
      ]"
    >
      {{ s.label }}
      <span v-if="counts?.[s.key] !== undefined" class="text-xs text-muted-foreground tabular-nums">{{ counts[s.key] }}</span>
    </RouterLink>
  </nav>
</template>
