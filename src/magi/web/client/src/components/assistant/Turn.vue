<script setup lang="ts">
// A turn of the planner. One that answers the operator or puts a card to him is a message: its text, its cards, and
// under them one quiet line for what it did. Any other is that quiet line alone, which opens onto all of it.
import { computed, ref, shallowRef, watch } from 'vue'
import ProposalCard from '@/components/assistant/ProposalCard.vue'
import QuietLine from '@/components/assistant/QuietLine.vue'
import TurnDetails from '@/components/assistant/TurnDetails.vue'
import Markdown from '@/components/magi/Markdown.vue'
import type { EngRef } from '@/lib/api'
import { loadRecord, reason, turnWords, type Decision, type Message, type ThreadLine } from '@/lib/assistant'

/** `aim`: the id of the record a link names, which opens. */
const props = defineProps<{ eng: EngRef; line: ThreadLine; aim?: string }>()
const emit = defineEmits<{ toggled: [open: boolean]; decided: [r: Decision]; edit: [line: string] }>()

const spoken = computed(() => props.line.cause === 'said' || !!props.line.proposals?.length)
const loaded = shallowRef<Message | null>(null)
const failure = ref('')
const whole = computed(() => (props.line.tools ? (props.line as ThreadLine & Message) : loaded.value))
const open = ref(props.line.id === props.aim)
watch(
  open,
  async (now) => {
    emit('toggled', now)
    if (!now || whole.value) return
    try {
      loaded.value = (await loadRecord(props.eng, props.line.id))[0] ?? null
      failure.value = ''
    } catch (e) {
      failure.value = reason(e)
    }
  },
  { immediate: open.value },
)

watch(
  () => props.aim,
  (id) => (open.value ||= props.line.id === id),
)

const words = computed(() => {
  const w = turnWords(props.line)
  if (!spoken.value && props.line.failed) return ['No answer', ...w]
  if (w.length) return w
  return [spoken.value ? 'How it got there' : 'Looked, and changed nothing']
})
/** Whether there is anything to open under a message. */
const told = computed(() => turnWords(props.line).length > 0 || !!whole.value?.tools?.length)
</script>

<template>
  <div class="space-y-3">
    <template v-if="spoken && whole">
      <Markdown v-if="whole.html" :html="whole.html" class="text-[15px] text-foreground" />
      <p v-if="whole.error" class="rounded-md border border-bad/45 px-3 py-2 text-sm wrap-anywhere text-bad">{{ whole.error }}</p>
      <ProposalCard v-for="p in whole.proposals" :key="p.id" :eng="eng" :card="p" @decided="emit('decided', $event)" @edit="emit('edit', $event)" />
    </template>
    <QuietLine v-if="!spoken || told" v-model:open="open" :words="words" :at="line.ts" :bad="!spoken && line.failed">
      <p v-if="failure" class="text-sm text-bad">{{ failure }}</p>
      <p v-else-if="!whole" class="text-sm text-muted-foreground">Loading…</p>
      <template v-else>
        <Markdown v-if="!spoken && whole.html" :html="whole.html" class="mb-3" />
        <p v-if="!spoken && whole.error" class="mb-3 text-sm wrap-anywhere text-bad">{{ whole.error }}</p>
        <TurnDetails :message="whole" />
      </template>
    </QuietLine>
  </div>
</template>
