<script setup lang="ts">
// A long text of a worker, a model or a target, drawn as text and cut to four lines until it is opened.
import { computed, ref } from 'vue'

/** `by`: whose words it is. `whole`: it is never cut, as for a text that an answer rests on. */
const props = defineProps<{ text: string; by?: string; whole?: boolean }>()
const LINES = 4
const open = ref(false)
const long = computed(() => !props.whole && (props.text.length > LINES * 80 || props.text.split('\n').length > LINES))
const words = computed(() => props.text.split(/\s+/).filter(Boolean).length)
</script>

<template>
  <div class="max-w-[76ch]">
    <p v-if="by" class="mb-0.5 text-xs text-muted-foreground">{{ by }}</p>
    <p :class="['text-sm leading-relaxed whitespace-pre-line wrap-anywhere', long && !open && 'line-clamp-4']">{{ text }}</p>
    <button v-if="long" type="button" :aria-expanded="open" class="mt-1 text-[13px] text-primary hover:underline max-sm:h-9" @click="open = !open">
      {{ open ? 'Show less' : `Show all (${words} words)` }}
    </button>
  </div>
</template>
