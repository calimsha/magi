<script setup lang="ts">
// What a planner's turn rested on and what it did: what woke it, what it looked at and read, and what it directed. A
// handler's question that it read stands in a box of its own and not among the records.
import { computed } from 'vue'
import ReadRecords from '@/components/assistant/ReadRecords.vue'
import WouldDirect from '@/components/assistant/WouldDirect.vue'
import { turnCause, type Message } from '@/lib/assistant'

const props = defineProps<{ message: Partial<Message> }>()

const QUESTION = /^#\d+ question: /
const read = computed(() => {
  const lines = props.message.read ?? []
  return props.message.questions?.length ? lines.filter((l) => !QUESTION.test(l)) : lines
})
const meta = computed(() => {
  const { cause, binding, asked } = props.message
  const models = asked?.join(', ') ?? ''
  return [cause && turnCause(props.message), binding, models && models !== binding && `asked ${models}`].filter(Boolean).join(' · ')
})
</script>

<template>
  <div class="space-y-3">
    <p v-if="meta" class="text-xs text-muted-foreground">{{ meta }}</p>
    <WouldDirect v-if="message.directives?.length" :directives="message.directives" />
    <details v-if="message.tools?.length">
      <summary class="w-fit cursor-pointer text-xs text-muted-foreground hover:text-foreground">What it looked at ({{ message.tools.length }})</summary>
      <div class="mt-1.5 flex flex-wrap gap-1.5">
        <span
          v-for="(c, i) in message.tools"
          :key="i"
          class="max-w-full rounded-sm border border-border bg-muted px-1.5 py-0.5 font-mono text-xs wrap-anywhere text-muted-foreground"
          >{{ c }}</span
        >
      </div>
    </details>
    <ReadRecords v-if="read.length" :lines="read" />
    <div v-if="message.questions?.length" class="rounded-md border border-border bg-muted/30 px-3 py-2">
      <div class="mb-1 text-xs font-medium text-muted-foreground">Handlers' questions</div>
      <ul class="space-y-1">
        <li v-for="(q, i) in message.questions" :key="i" class="text-[13px] wrap-anywhere text-muted-foreground">{{ q }}</li>
      </ul>
    </div>
    <p v-if="message.note" class="text-xs text-muted-foreground">{{ message.note }}</p>
  </div>
</template>
