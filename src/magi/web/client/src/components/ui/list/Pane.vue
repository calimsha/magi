<script setup lang="ts">
// The whole of one thing at a route of its own: beside its list on a wide window, in the list's place on a narrow one.
// It takes the focus when it opens, and `Split` gives it back.
import { ArrowLeft, X } from '@lucide/vue'
import { onMounted, useTemplateRef } from 'vue'
import { RouterLink, type RouteLocationRaw } from 'vue-router'

/** `list`: the name of the list that `back` leads to. */
defineProps<{ title: string; back: RouteLocationRaw; list: string }>()
const root = useTemplateRef<HTMLElement>('root')
onMounted(() => root.value?.focus({ preventScroll: true }))
</script>

<template>
  <aside
    ref="root"
    tabindex="-1"
    aria-labelledby="pane-title"
    class="min-w-0 rounded-lg border border-border bg-card outline-none lg:sticky lg:top-[calc(var(--frame)+3.5rem)] lg:max-h-[calc(100vh-var(--frame)-4.5rem)] lg:overflow-y-auto"
  >
    <RouterLink
      :to="back"
      class="sticky top-[var(--frame)] z-[3] flex h-10 items-center gap-1.5 rounded-t-lg bg-card px-3 text-sm text-primary hover:underline lg:hidden"
      ><ArrowLeft class="size-4" /> {{ list }}</RouterLink
    >
    <header class="z-[2] border-b border-border bg-card px-3 pt-1 pb-2.5 sm:px-4 lg:sticky lg:top-0 lg:pt-3">
      <div class="flex items-start gap-3">
        <h2 id="pane-title" class="min-w-0 flex-1 text-base leading-snug font-semibold wrap-anywhere">{{ title }}</h2>
        <RouterLink :to="back" :aria-label="`Close, back to ${list}`" class="hidden rounded-sm p-1 text-muted-foreground hover:text-foreground lg:block"><X class="size-4" /></RouterLink>
      </div>
      <div class="mt-2 flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground"><slot name="meta" /></div>
    </header>
    <div class="divide-y divide-border [&>section]:p-3 sm:[&>section]:px-4"><slot /></div>
  </aside>
</template>
