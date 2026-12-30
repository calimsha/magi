<script setup lang="ts">
// A list in groups, which their headings fold. What the slot `beside` draws for a line stands at its end, outside its
// link.
import { ChevronRight } from '@lucide/vue'
import { reactive } from 'vue'
import type { RouteLocationRaw } from 'vue-router'
import Line from './Line.vue'
import More from './More.vue'
import { MORE, type LineGroup } from '.'

const props = defineProps<{ groups: LineGroup[]; to: (id: string) => RouteLocationRaw | undefined; current: string | null }>()
defineEmits<{ more: [key: string] }>()
defineSlots<{ beside?: (line: { id: string }) => unknown }>()

/** The groups whose heading was pressed, each open or not since. */
const pressed = reactive<Record<string, boolean>>({})
const isOpen = (g: LineGroup) => pressed[g.key] ?? g.open
</script>

<template>
  <div class="@container overflow-clip rounded-lg border border-border bg-card">
    <section v-for="g in props.groups" :key="g.key" class="border-t border-border first:border-t-0">
      <p v-if="g.rule" class="flex items-center gap-3 border-b border-border px-3 py-1.5 text-xs font-medium text-primary">
        <span class="h-px flex-1 bg-primary/50" />{{ g.rule }}<span class="h-px flex-1 bg-primary/50" />
      </p>
      <h2 class="max-sm:sticky max-sm:top-[var(--frame)] max-sm:z-[5]">
        <button
          type="button"
          class="flex min-h-9 w-full flex-wrap items-center gap-x-2 bg-muted px-3 py-1 text-left text-[13px] font-semibold focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring sm:min-h-[34px]"
          :aria-expanded="isOpen(g)"
          :aria-controls="`group-${g.key}`"
          @click="pressed[g.key] = !isOpen(g)"
        >
          <ChevronRight :class="['size-3.5 shrink-0 text-muted-foreground', isOpen(g) && 'rotate-90']" />
          <span class="min-w-0">{{ g.label }}</span>
          <span class="font-normal text-muted-foreground tabular-nums">{{ g.total }}<template v-if="g.of !== g.total"> of {{ g.of }}</template></span>
          <span v-if="g.note" class="min-w-0 font-normal text-muted-foreground">{{ g.note }}</span>
        </button>
      </h2>
      <div v-show="isOpen(g)" :id="`group-${g.key}`">
        <p v-if="g.hint" class="border-t border-border px-3 py-2 text-[13px] text-muted-foreground">{{ g.hint }}</p>
        <div v-for="l in g.lines" :key="`${l.id} ${l.where}`" class="flex">
          <Line :line="l" :to="to(l.id)" :current="current === l.id" class="min-w-0 flex-1" />
          <div v-if="$slots.beside" class="flex w-28 shrink-0 items-center justify-end border-t border-border pr-3"><slot name="beside" :id="l.id" /></div>
        </div>
        <More v-if="g.left" @press="$emit('more', g.key)">Show {{ g.left > MORE ? `${MORE} more of the ${g.left} left` : `the ${g.left} more` }}</More>
      </div>
    </section>
  </div>
</template>
