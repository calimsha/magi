<script setup lang="ts">
// One thing in one row, a link to its pane where `to` gives one. In a narrow list, as on a phone or beside an open
// pane, the place and the chips take a second row.
import { RouterLink, type RouteLocationRaw } from 'vue-router'
import Chip from './Chip.vue'
import type { LineRow } from '.'

defineProps<{ line: LineRow; to?: RouteLocationRaw; current: boolean }>()
</script>

<template>
  <component
    :is="to ? RouterLink : 'div'"
    :id="`line-${line.id}`"
    :to="to"
    :aria-current="to && (current ? 'true' : 'false')"
    :class="[
      'grid min-h-14 scroll-mt-[calc(var(--frame)+6rem)] grid-cols-[8px_minmax(0,1fr)_auto] items-center gap-x-2.5 gap-y-0.5 border-t border-border px-3 py-2 text-sm sm:min-h-10 @3xl:grid-cols-[8px_minmax(0,1fr)_230px_250px_auto] @3xl:py-1',
      'focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring',
      line.under && 'pl-7',
      current ? 'bg-accent shadow-[inset_3px_0_0_var(--primary)]' : to && 'hover:bg-muted/55',
    ]"
  >
    <span role="img" :aria-label="line.says" :class="['size-2 rounded-full max-sm:mt-1.5 max-sm:self-start', line.dot]" />
    <span :class="['font-medium wrap-anywhere max-sm:line-clamp-2 sm:truncate', line.mono && 'font-mono text-[13px]']" :title="line.name">{{ line.name }}</span>
    <span class="min-w-13 text-right text-xs whitespace-nowrap text-muted-foreground max-sm:self-start @3xl:col-start-5 @3xl:row-start-1">{{ line.end ?? line.id }}</span>
    <span class="col-span-2 col-start-2 flex min-w-0 items-center gap-1.5 @3xl:contents">
      <span :class="['min-w-0 truncate text-[13px] text-muted-foreground @3xl:col-start-3 @3xl:row-start-1', !line.mono && 'font-mono']" :title="line.where">{{ line.where }}</span>
      <span class="flex max-w-[70%] min-w-0 shrink-0 flex-wrap items-center gap-x-1.5 gap-y-1 @3xl:col-start-4 @3xl:row-start-1 @3xl:max-w-none">
        <Chip v-for="c in line.chips" :key="c.text" :tone="c.tone">{{ c.text }}</Chip>
      </span>
    </span>
  </component>
</template>
