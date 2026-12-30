<script setup lang="ts">
// A planner's turn still being written. Its stream replays it from the start on every connection, so each one builds
// anew what is shown. The text is drawn as text, never as markup: only the finished record has sanitised markup. Of a
// turn that answers no message of the operator's only the quiet line shows, and its cards.
import { LoaderCircle } from '@lucide/vue'
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import ProposalCard from '@/components/assistant/ProposalCard.vue'
import { Button } from '@/components/ui/button'
import type { EngRef } from '@/lib/api'
import { answerUrl, didWords, followAnswer, type Decision, type Message, type Proposal } from '@/lib/assistant'
import { plural } from '@/lib/format'

const props = defineProps<{ eng: EngRef; message: Message }>()
const emit = defineEmits<{ decided: [r: Decision]; edit: [line: string]; reload: [] }>()

const looked = ref(0)
const text = ref('')
const cards = ref<Proposal[]>([])
const did = ref<Record<string, number>>({})
const failure = ref<string | null>(null)

let close: (() => void) | null = null

function forget() {
  looked.value = 0
  text.value = ''
  cards.value = []
  did.value = {}
}

onMounted(() => {
  close = followAnswer(answerUrl(props.eng, props.message.id), {
    open: forget,
    text: (t) => {
      text.value = t
    },
    tool: () => {
      looked.value++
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

const spoken = computed(() => props.message.cause === 'said')
const words = computed(() =>
  [spoken.value ? 'Answering' : 'The planner is working', looked.value && `looked at ${plural(looked.value, 'thing')}`, ...didWords(did.value)]
    .filter(Boolean)
    .join(' · '),
)
</script>

<template>
  <div aria-busy="true" class="space-y-3">
    <p v-if="spoken && text" class="text-[15px] leading-relaxed wrap-anywhere whitespace-pre-wrap">{{ text }}</p>
    <ProposalCard v-for="p in cards" :key="p.id" :eng="eng" :card="p" @decided="emit('decided', $event)" @edit="emit('edit', $event)" />
    <p v-if="!failure" class="flex items-center gap-1.5 text-[13px] text-faint">
      <LoaderCircle class="size-3.5 shrink-0 animate-spin motion-reduce:animate-none" /> {{ words }}
    </p>
    <div v-else class="flex flex-wrap items-center gap-3 rounded-md border border-bad/45 px-3 py-2 text-sm text-bad">
      <span class="flex-1">{{ failure }}</span>
      <Button size="sm" variant="outline" @click="emit('reload')">Reload the conversation</Button>
    </div>
  </div>
</template>
