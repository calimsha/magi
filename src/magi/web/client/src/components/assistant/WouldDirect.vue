<script setup lang="ts">
// The directives a planner's turn named. What a planner on trial would have directed was applied to nothing, and stands
// under a heading of its own.
import { computed } from 'vue'
import NamedValues from '@/components/assistant/NamedValues.vue'
import { Chip } from '@/components/ui/list'
import type { Directive } from '@/lib/assistant'
import { choice, word } from '@/lib/words'

const props = defineProps<{ directives: Directive[] }>()
const groups = computed(() =>
  [
    { head: 'Directed', of: props.directives.filter((d) => !d.trial) },
    { head: 'Would have directed: the planner is on trial, and nothing of this was applied', of: props.directives.filter((d) => d.trial) },
  ].filter((g) => g.of.length),
)
</script>

<template>
  <div>
    <div v-for="g in groups" :key="g.head" class="mt-3 rounded-md first:mt-0 border border-border bg-muted/30 px-3 py-2 text-sm">
      <div class="mb-1 text-xs font-medium text-muted-foreground">{{ g.head }}</div>
      <ul class="space-y-2.5">
        <li v-for="(d, i) in g.of" :key="i" :class="!d.name && 'text-[13px] wrap-anywhere text-muted-foreground'">
          <template v-if="!d.name"><b class="font-medium text-foreground">{{ word('did', d.did) }}</b> {{ d.line }}</template>
          <template v-else>
            <p class="flex flex-wrap items-center gap-2">
              <b class="font-semibold">{{ choice('planner_directs', d.name).label }}</b>
              <Chip v-if="d.refused" tone="bad">Refused</Chip>
              <span class="text-[13px] text-muted-foreground">{{ choice('planner_directs', d.name).line }}</span>
            </p>
            <NamedValues :values="d.says" class="mt-1.5" />
            <details v-if="!d.refused" class="mt-1 text-[13px] text-muted-foreground" :open="!d.says.length">
              <summary class="cursor-pointer hover:text-foreground">As recorded</summary>
              <code class="font-mono wrap-anywhere">{{ d.line }}</code>
            </details>
          </template>
        </li>
      </ul>
    </div>
  </div>
</template>
