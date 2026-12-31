<script setup lang="ts">
// A turn of the planner. One that answers the operator or puts a card to him is a message: its text, its cards, and
// under them one quiet line for what it did. Any other is that quiet line alone, which opens onto all of it. Of a turn
// that took a message on its way only the last part stands here.
import { computed, ref, shallowRef, watch } from 'vue'
import ProposalCard from '@/components/assistant/ProposalCard.vue'
import QuietLine from '@/components/assistant/QuietLine.vue'
import TurnDetails from '@/components/assistant/TurnDetails.vue'
import Markdown from '@/components/magi/Markdown.vue'
import type { EngRef } from '@/lib/api'
import { loadRecord, reason, spoken as isSpoken, told, turnWords, type Decision, type Message, type ThreadLine } from '@/lib/assistant'

const props = defineProps<{ eng: EngRef; line: ThreadLine }>()
const emit = defineEmits<{ decided: [r: Decision]; edit: [line: string] }>()
const open = defineModel<boolean>('open', { default: false })

const spoken = computed(() => isSpoken(props.line))
const loaded = shallowRef<Message | null>(null)
const failure = ref('')
const whole = computed(() => (props.line.tools ? (props.line as ThreadLine & Message) : loaded.value))
const last = computed(() => whole.value?.parts?.at(-1) ?? whole.value)
watch(
  open,
  async (now) => {
    if (!now || whole.value) return
    try {
      loaded.value = (await loadRecord(props.eng, props.line.id))[0] ?? null
      failure.value = ''
    } catch (e) {
      failure.value = reason(e)
    }
  },
  { immediate: true },
)

const words = computed(() => {
  const w = turnWords(props.line)
  if (!spoken.value && props.line.failed) return ['No answer', ...w]
  if (w.length) return w
  return [spoken.value ? 'How it got there' : 'Looked, and changed nothing']
})
</script>

<template>
  <div class="space-y-3">
    <template v-if="spoken && whole">
      <Markdown v-if="last?.html" :html="last.html" class="text-[15px] text-foreground" />
      <p v-if="whole.error && !whole.said?.length" class="text-[13px] wrap-anywhere text-faint">{{ whole.error }}</p>
      <ProposalCard v-for="p in whole.proposals" :key="p.id" :eng="eng" :card="p" @decided="emit('decided', $event)" @edit="emit('edit', $event)" />
    </template>
    <QuietLine v-if="!spoken || told(line)" v-model:open="open" :words="words" :at="line.ts" :bad="!spoken && line.failed">
      <p v-if="failure" class="text-sm text-bad">{{ failure }}</p>
      <p v-else-if="!whole" class="text-sm text-muted-foreground">Loading…</p>
      <template v-else>
        <Markdown v-if="!spoken && whole.html" :html="whole.html" class="mb-3" />
        <p v-if="!spoken && whole.error" class="mb-3 text-sm wrap-anywhere text-bad">{{ whole.error }}</p>
        <TurnDetails :message="{ ...whole, tools: last?.tools }" />
      </template>
    </QuietLine>
  </div>
</template>
