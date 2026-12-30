<script setup lang="ts">
// One quiet line of the conversation, cut to one line until it opens in place onto what it tells. `words`: its parts,
// and without any what it tells stands alone; `at`: its time, or its last one where it goes back to `since`.
import { ChevronRight } from '@lucide/vue'
import { span } from '@/lib/assistant'

defineProps<{ words: string[]; at?: string | null; since?: string | null; bad?: boolean }>()
const open = defineModel<boolean>('open', { default: false })
</script>

<template>
  <div aria-live="off">
    <button
      v-if="words.length"
      type="button"
      :aria-expanded="open"
      class="flex max-w-full items-start gap-1 rounded-sm text-left text-[13px] text-faint hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring max-sm:min-h-9"
      @click="open = !open"
    >
      <ChevronRight :class="['mt-[3px] size-3.5 shrink-0', open && 'rotate-90']" />
      <span :class="['min-w-0', open ? 'wrap-anywhere' : 'truncate']">
        <span v-if="at" class="mr-2 tabular-nums">{{ span(at, since ?? at) }}</span>
        <span :class="bad && 'text-bad'">{{ words.join(' · ') }}</span>
      </span>
    </button>
    <div v-if="open || !words.length" :class="words.length ? 'mt-2 mb-1 border-l border-border pl-3' : ''"><slot /></div>
  </div>
</template>
