<script setup lang="ts">
// What is open on a picture of the Chain page, under it over its whole width.
import { X } from '@lucide/vue'
import { nextTick, useTemplateRef, watch } from 'vue'

const props = defineProps<{ id: string; title: string; back: string }>()
defineEmits<{ close: [] }>()
const root = useTemplateRef<HTMLElement>('root')
watch(
  () => props.id,
  async () => {
    await nextTick()
    root.value?.scrollIntoView({ block: 'nearest', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' })
  },
  { immediate: true },
)
</script>

<template>
  <aside ref="root" aria-labelledby="map-pane" class="scroll-mt-[calc(var(--frame)+1rem)] scroll-mb-4 rounded-lg border border-border bg-card">
    <header class="px-4 pt-3 pb-2.5">
      <div class="flex items-start gap-3">
        <h2 id="map-pane" class="min-w-0 flex-1 text-base leading-snug font-semibold wrap-anywhere">{{ title }}</h2>
        <button type="button" :aria-label="`Close, back to ${back}`" class="rounded-sm p-1 text-muted-foreground hover:text-foreground focus-visible:outline-2 focus-visible:outline-ring" @click="$emit('close')"><X class="size-4" /></button>
      </div>
      <div class="mt-0.5 flex flex-wrap gap-x-3.5 gap-y-0.5 text-xs text-muted-foreground wrap-anywhere"><slot name="meta" /></div>
    </header>
    <div class="divide-y divide-border border-t border-border [&_h3]:mb-1.5 [&_h3]:text-xs [&_h3]:font-semibold [&_h3]:text-muted-foreground [&>section]:px-4 [&>section]:py-3"><slot /></div>
  </aside>
</template>
