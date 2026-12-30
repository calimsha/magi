<script setup lang="ts">
// A part of a page that is closed until it is pressed: what it holds in a few words, and at the end when it last changed.
import { ChevronRight } from '@lucide/vue'

defineProps<{ says: string; end?: string }>()
const open = defineModel<boolean>('open', { default: false })
</script>

<template>
  <div class="rounded-lg border border-border bg-card">
    <button
      type="button"
      :aria-expanded="open"
      class="flex min-h-11 w-full items-center gap-x-2.5 gap-y-0.5 max-sm:flex-wrap rounded-lg px-3 py-2 text-left text-sm hover:bg-muted/55 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
      @click="open = !open"
    >
      <ChevronRight :class="['size-3.5 shrink-0 text-muted-foreground', open && 'rotate-90']" />
      <span class="min-w-0 flex-1 max-sm:basis-[calc(100%-2rem)]">{{ says }}</span>
      <span v-if="end" class="shrink-0 text-xs text-muted-foreground max-sm:pl-6">{{ end }}</span>
    </button>
    <div v-if="open" class="border-t border-border p-3 sm:pl-9"><slot /></div>
  </div>
</template>
