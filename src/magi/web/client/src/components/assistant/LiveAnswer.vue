<script setup lang="ts">
// A planner's turn still being written. Its stream replays it from the start on every connection, so each one builds
// anew what is shown. The text is drawn as text, never as markup: only the finished record has sanitised markup. A turn
// that answers the operator shows its words since his last message, any other one quiet line that says what it is at; the
// cards of both show. A message that the turn takes on its way changes what is its answer, so the thread is read again.
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import ProposalCard from '@/components/assistant/ProposalCard.vue'
import QuietLine from '@/components/assistant/QuietLine.vue'
import TurnDetails from '@/components/assistant/TurnDetails.vue'
import { Button } from '@/components/ui/button'
import type { EngRef } from '@/lib/api'
import { answers, answerUrl, didWords, followAnswer, lookedWords, workWords, type Decision, type Message, type Part, type Proposal } from '@/lib/assistant'

const props = defineProps<{ eng: EngRef; message: Message }>()
const emit = defineEmits<{ decided: [r: Decision]; edit: [line: string]; reload: [] }>()

const text = ref('')
const tools = ref<string[]>([])
const parts = ref<Part[]>(props.message.parts ?? [])
const cards = ref<Proposal[]>([])
const did = ref<Record<string, number>>({})
const failure = ref<string | null>(null)

let close: (() => void) | null = null

function forget() {
  text.value = ''
  tools.value = []
  parts.value = props.message.parts ?? []
  cards.value = []
  did.value = {}
}

onMounted(() => {
  close = followAnswer(answerUrl(props.eng, props.message.id), {
    open: forget,
    text: (t) => {
      text.value = t
    },
    tool: (label) => {
      tools.value.push(label)
    },
    parts: (p) => {
      parts.value = p
      if (p.length !== (props.message.parts?.length ?? 0)) emit('reload')
    },
    proposal: (card) => {
      cards.value.push(card)
    },
    directive: (d) => {
      if (d.did) did.value[d.did] = (did.value[d.did] ?? 0) + 1
    },
    done: () => emit('reload'),
    failed: (why) => {
      failure.value = why
    },
  })
})
onBeforeUnmount(() => close?.())

const answering = computed(() => answers(props.message))
const part = computed(() => parts.value.at(-1) ?? { text: text.value, tools: tools.value })
const acts = computed(() => didWords(did.value))
const words = computed(() => (answering.value ? [...acts.value, ...lookedWords(part.value.tools)] : [workWords(props.message)]))
</script>

<template>
  <div aria-busy="true" class="space-y-3">
    <p v-if="answering && part.text" class="text-[15px] leading-relaxed wrap-anywhere whitespace-pre-wrap">{{ part.text }}</p>
    <ProposalCard v-for="p in cards" :key="p.id" :eng="eng" :card="p" @decided="emit('decided', $event)" @edit="emit('edit', $event)" />
    <QuietLine v-if="words.length" :words="words" :live="!answering && !failure">
      <template v-if="!answering">
        <p v-if="acts.length" class="mb-3 text-[13px] text-muted-foreground">{{ acts.join(' · ') }}</p>
        <p v-if="part.text" class="mb-3 text-sm wrap-anywhere whitespace-pre-wrap">{{ part.text }}</p>
      </template>
      <TurnDetails :message="{ tools: part.tools }" />
    </QuietLine>
    <div v-if="failure" class="flex flex-wrap items-center gap-3 rounded-md border border-bad/45 px-3 py-2 text-sm text-bad">
      <span class="flex-1">{{ failure }}</span>
      <Button size="sm" variant="outline" @click="emit('reload')">Reload the conversation</Button>
    </div>
  </div>
</template>
