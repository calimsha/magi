<script setup lang="ts">
// A state as a word in its tone; the tone alone never says it.
import type { ChipTone } from '.'

withDefaults(defineProps<{ tone?: ChipTone }>(), { tone: 'muted' })

const TONE: Record<ChipTone, string> = {
  ok: 'border-ok/45 text-ok',
  warn: 'border-warn/45 text-warn',
  bad: 'border-bad/45 text-bad',
  you: 'border-primary/50 text-primary',
  muted: 'border-border text-muted-foreground',
  critical: 'border-sev-critical/45 text-sev-critical',
  high: 'border-sev-high/45 text-sev-high',
  medium: 'border-sev-medium/45 text-sev-medium',
  low: 'border-sev-low/45 text-sev-low',
  info: 'border-sev-info/45 text-sev-info',
  unrated: 'border-border text-muted-foreground',
}
</script>

<template>
  <span :class="['inline-flex min-h-[22px] max-w-full shrink-0 items-center gap-1 rounded-sm border bg-card px-1.5 text-xs font-medium wrap-anywhere', TONE[tone]]"><slot /></span>
</template>
