<script setup lang="ts">
// What a settings page opens on: each value that differs from its default, with that default, and the way to it.
import { RouterLink, type RouteLocationRaw } from 'vue-router'
import { said, type Different } from '@/lib/settings'

defineProps<{ rows: Different[]; to: (section: string) => RouteLocationRaw }>()
const FEW = 8
</script>

<template>
  <section class="rounded-lg border border-border bg-card p-4">
    <p v-if="!rows.length" class="text-sm text-muted-foreground">Nothing differs from the defaults.</p>
    <details v-else :open="rows.length <= FEW">
      <summary class="cursor-pointer text-sm font-semibold">Differs from the defaults: {{ rows.length }}</summary>
      <dl class="mt-2 grid grid-cols-[minmax(0,1fr)_minmax(0,1.3fr)] gap-x-8 gap-y-1.5 text-sm">
        <template v-for="r in rows" :key="r.key">
          <dt class="min-w-0">
            <RouterLink :to="to(r.section)" class="hover:underline">{{ r.control.label }}</RouterLink>
            <span class="block font-mono text-xs wrap-anywhere text-faint">{{ r.key }}</span>
          </dt>
          <dd class="min-w-0 wrap-anywhere">
            <span class="line-clamp-2">{{ said(r.control, r.value) }}</span>
            <span class="line-clamp-1 text-xs text-muted-foreground">default: {{ said(r.control, r.default) }}</span>
          </dd>
        </template>
      </dl>
    </details>
  </section>
</template>
