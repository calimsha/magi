<script setup lang="ts">
// The sections of the harness settings, grouped, each with its count where it has one.
import { RouterLink } from 'vue-router'
import type { HSection } from '@/lib/settings'
import { cn } from '@/lib/utils'

defineProps<{ groups: HSection['groups']; current: string }>()
</script>

<template>
  <nav aria-label="Settings sections" class="flex flex-wrap gap-x-8 gap-y-4 lg:sticky lg:top-6 lg:block lg:space-y-5 lg:self-start">
    <div v-for="g in groups" :key="g.title">
      <p class="display mb-1.5 px-2 text-xs font-semibold text-faint">{{ g.title }}</p>
      <ul class="flex flex-wrap gap-1 lg:flex-col lg:gap-0.5">
        <li v-for="it in g.items" :key="it.key">
          <RouterLink
            :to="`/settings/${it.key}`"
            :aria-current="it.key === current ? 'page' : undefined"
            :class="
              cn(
                'flex items-center justify-between gap-2 rounded-md px-2 py-1.5 text-sm transition-colors',
                it.key === current ? 'bg-primary/10 text-primary' : 'text-muted-foreground hover:bg-muted hover:text-foreground',
              )
            "
          >
            <span>{{ it.title }}</span>
            <span v-if="it.count !== null && it.count !== undefined" class="rounded-full bg-muted px-1.5 text-xs text-muted-foreground">{{
              it.count
            }}</span>
          </RouterLink>
        </li>
      </ul>
    </div>
  </nav>
</template>
