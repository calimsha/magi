<script setup lang="ts">
// One record of the thread whole, drawn by its role. A handler's question that a turn read stands in a box of its own
// and not among the records.
import { computed } from 'vue'
import GatePosting from '@/components/assistant/GatePosting.vue'
import LiveAnswer from '@/components/assistant/LiveAnswer.vue'
import ProposalCard from '@/components/assistant/ProposalCard.vue'
import ReadRecords from '@/components/assistant/ReadRecords.vue'
import WouldDirect from '@/components/assistant/WouldDirect.vue'
import Markdown from '@/components/magi/Markdown.vue'
import type { EngRef } from '@/lib/api'
import { turnCause, type Decision, type Message } from '@/lib/assistant'

const props = defineProps<{ eng: EngRef; message: Message }>()
defineEmits<{ decided: [r: Decision]; edit: [line: string]; reload: [] }>()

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
  <GatePosting v-if="message.role === 'gate'" :eng="eng" :message="message" @decided="$emit('decided', $event)" />
  <LiveAnswer
    v-else-if="message.state === 'pending'"
    :eng="eng"
    :message="message"
    @decided="$emit('decided', $event)"
    @edit="$emit('edit', $event)"
    @reload="$emit('reload')"
  />
  <div v-else-if="message.role === 'planner'" class="max-w-3xl">
    <p v-if="meta" class="mb-2 text-xs text-muted-foreground">{{ meta }}</p>
    <details v-if="message.tools?.length" class="mb-2">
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
    <div v-if="message.questions?.length" class="mb-3 rounded-md border border-border bg-muted/30 px-3 py-2">
      <div class="mb-1 text-xs font-medium text-muted-foreground">Handlers' questions</div>
      <ul class="space-y-1">
        <li v-for="(q, i) in message.questions" :key="i" class="text-[13px] wrap-anywhere text-muted-foreground">{{ q }}</li>
      </ul>
    </div>
    <Markdown v-if="message.html" :html="message.html" />
    <WouldDirect v-if="message.directives?.length" :directives="message.directives" />
    <p v-if="message.error" class="mt-2 rounded-md border border-bad/45 px-3 py-2 text-sm wrap-anywhere text-bad">{{ message.error }}</p>
    <div v-if="message.proposals?.length" class="mt-3 space-y-2">
      <ProposalCard
        v-for="p in message.proposals"
        :key="p.id"
        :eng="eng"
        :card="p"
        @decided="$emit('decided', $event)"
        @edit="$emit('edit', $event)"
      />
    </div>
    <p v-if="message.note" class="mt-2 text-xs text-muted-foreground">{{ message.note }}</p>
  </div>
  <p
    v-else
    :class="[
      'max-w-3xl leading-relaxed wrap-anywhere whitespace-pre-wrap',
      message.role === 'command' || message.role === 'result' ? 'font-mono text-[13px]' : 'text-sm',
      message.role === 'result' && !message.ok && 'text-bad',
    ]"
  >
    {{ message.text }}
  </p>
</template>
