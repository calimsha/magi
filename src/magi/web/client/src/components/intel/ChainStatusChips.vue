<script setup lang="ts">
// The statuses of the chain's links, each a button that shows or hides the links, or the paths with a link, of it.
import { useChainUi } from '@/lib/chain'
import { word } from '@/lib/words'

defineProps<{ counts: Record<string, number>; label?: string }>()
const ui = useChainUi()
const TONE = { confirmed: 'border-ok/50 text-ok', hypothesis: 'border-warn/50 text-warn', failed: 'border-bad/50 text-bad' } as const
</script>

<template>
  <div role="group" aria-label="Status of the links" class="flex flex-wrap items-center gap-1.5 text-xs">
    <span class="text-muted-foreground">{{ label ?? 'links' }}</span>
    <button
      v-for="(tone, s) in TONE"
      :key="s"
      type="button"
      :aria-pressed="ui.status[s]"
      :class="['h-7 rounded-full border px-2.5 text-[13px] focus-visible:outline-2 focus-visible:outline-ring', ui.status[s] ? tone : 'border-border text-muted-foreground line-through']"
      @click="ui.status[s] = !ui.status[s]"
    >
      {{ word('link-status', s) }} {{ counts[s] ?? 0 }}
    </button>
  </div>
</template>
