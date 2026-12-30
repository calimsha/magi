<script setup lang="ts">
// The facts recorded on one host or component, grouped by what they state. A long list starts closed.
import { ChevronDown, ChevronRight } from '@lucide/vue'
import { computed, ref } from 'vue'
import type { FactGroup } from '@/lib/activity'
import { word } from '@/lib/words'
import { FIELD } from '@/components/ui/list'

const OPEN_UP_TO = 12

const props = defineProps<{ groups: FactGroup[]; total: number }>()

const open = ref(props.total <= OPEN_UP_TO)
const filter = ref('')

/** Who recorded a host's fact. A component's fact does not say. */
const by = (recorded?: string[]) => (recorded ?? []).map((b) => word('recorded-by', b)).join(', ')

const shown = computed(() => {
  const q = filter.value.trim().toLowerCase()
  if (!q) return props.groups
  return props.groups
    .map((g) => ({
      what: g.what,
      facts: g.facts.filter((f) => `${g.what}\n${f.value}\n${f.method ?? ''}\n${by(f.by)}`.toLowerCase().includes(q)),
    }))
    .filter((g) => g.facts.length > 0)
})
</script>

<template>
  <div>
    <div class="flex flex-wrap items-center justify-between gap-2">
      <button
        type="button"
        class="inline-flex items-center gap-1 text-xs font-medium tracking-wide text-muted-foreground uppercase hover:text-foreground"
        :aria-expanded="open"
        @click="open = !open"
      >
        <component :is="open ? ChevronDown : ChevronRight" class="size-3.5" aria-hidden="true" />
        Facts · {{ total }}
        <span class="normal-case">{{ open ? '(hide)' : '(show)' }}</span>
      </button>
      <input
        v-if="open && total > OPEN_UP_TO"
        v-model="filter"
        type="search"
        placeholder="Filter facts"
        aria-label="Filter facts"
        :class="[FIELD, 'w-56']"
      />
    </div>
    <div v-if="open" class="mt-2 divide-y divide-border rounded-lg border border-border">
      <p v-if="!shown.length" class="px-3 py-2 text-sm text-muted-foreground">No fact matches.</p>
      <div v-for="(g, gi) in shown" :key="`${gi}-${g.what}`" class="px-3 py-2">
        <div class="text-xs font-medium tracking-wide text-muted-foreground uppercase">{{ g.what }}</div>
        <ul class="mt-1 space-y-1">
          <li v-for="(f, fi) in g.facts" :key="fi" class="text-sm">
            <span class="break-words text-foreground">{{ f.value }}</span>
            <span
              v-if="f.confidence"
              class="ml-2 rounded-sm border border-border bg-muted px-1.5 py-0.5 align-middle text-xs text-muted-foreground"
            >{{ f.confidence }}</span>
            <span v-if="f.method" class="ml-2 text-xs break-words text-muted-foreground">{{ f.method }}</span>
            <span v-if="f.by" class="ml-2 text-xs break-words text-muted-foreground">recorded by {{ by(f.by) }}</span>
          </li>
        </ul>
      </div>
    </div>
  </div>
</template>
