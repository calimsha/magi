<script setup lang="ts">
// How the server reads each scope line. An entry that the kind of work does not take gets a warning, and the engagement
// is created all the same.
import { CircleX, TriangleAlert } from '@lucide/vue'
import { Chip } from '@/components/ui/list'
import type { ScopeLine } from '@/lib/system'

defineProps<{ entries: ScopeLine[]; work: string }>()
</script>

<template>
  <ul v-if="entries.length" class="divide-y divide-border rounded-md border border-border bg-card/60">
    <li v-for="(e, i) in entries" :key="i" class="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 px-3 py-2 text-sm">
      <template v-if="e.error">
        <CircleX class="size-3.5 translate-y-0.5 self-center text-bad" />
        <code class="font-mono text-xs break-all">{{ e.line }}</code>
        <span class="text-xs text-bad">{{ e.error }}</span>
      </template>
      <template v-else>
        <span class="w-24 text-xs tracking-wider text-faint uppercase">{{ e.kind }}</span>
        <code class="font-mono text-xs break-all text-code">{{ e.value }}</code>
        <Chip v-if="e.first" tone="ok">named first</Chip>
        <span v-if="e.commit" class="font-mono text-xs text-faint">@ {{ e.commit }}</span>
        <span v-else-if="e.kind === 'repo'" class="text-xs text-faint">at its default branch's head (@sha pins one)</span>
        <span v-if="!e.allowed" class="flex items-center gap-1 text-xs text-warn">
          <TriangleAlert class="size-3.5" /> {{ work }} does not take {{ e.kind }} entries: it is created, then reported
        </span>
        <span v-if="e.hint" class="w-full pl-27 text-xs text-muted-foreground">{{ e.hint }}</span>
      </template>
    </li>
  </ul>
</template>
