<script setup lang="ts">
// The search box of a list, with its other filters in the slot. The server reads what is typed.
import { Search } from '@lucide/vue'
import { FIELD } from '.'

defineProps<{ noun: string; find: string; total?: number; of?: number; filtered: boolean }>()
defineEmits<{ clear: [] }>()
const text = defineModel<string | number>({ required: true })
</script>

<template>
  <form class="z-10 flex flex-wrap items-center gap-2 bg-background py-2 sm:sticky sm:top-[var(--frame)]" role="search" :aria-label="`Filter the ${noun}s`" @submit.prevent>
    <label class="relative w-full sm:w-80">
      <Search class="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
      <input v-model="text" type="search" :placeholder="find" :aria-label="`Find a ${noun}: ${find}`" :class="[FIELD, 'w-full pl-8']" />
    </label>
    <slot />
    <span v-if="filtered" class="ml-auto flex items-center gap-3 text-[13px] text-muted-foreground">
      <span v-if="of !== undefined" aria-live="polite">{{ total }} of {{ of }}</span>
      <button type="button" class="text-primary hover:underline max-sm:h-9" @click="$emit('clear')">Clear</button>
    </span>
  </form>
</template>
