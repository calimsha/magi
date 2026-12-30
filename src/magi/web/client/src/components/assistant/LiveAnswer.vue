<script setup lang="ts">
// A planner's turn still being written. Its stream replays it from the start on every connection, so each one builds
// anew what is shown. The text is drawn as text, never as markup: only the finished record has sanitised markup.
import { LoaderCircle } from '@lucide/vue'
import { onBeforeUnmount, onMounted, ref } from 'vue'
import ProposalCard from '@/components/assistant/ProposalCard.vue'
import ReadRecords from '@/components/assistant/ReadRecords.vue'
import WouldDirect from '@/components/assistant/WouldDirect.vue'
import { Button } from '@/components/ui/button'
import type { EngRef } from '@/lib/api'
import { answerUrl, followAnswer, turnCause, type Decision, type Directive, type Message, type Proposal } from '@/lib/assistant'

const props = defineProps<{ eng: EngRef; message: Message }>()
const emit = defineEmits<{ decided: [r: Decision]; edit: [line: string]; reload: [] }>()

const tools = ref<string[]>([])
const text = ref('')
const cards = ref<Proposal[]>([])
const directives = ref<Directive[]>([])
const failure = ref<string | null>(null)

let close: (() => void) | null = null

function forget() {
  tools.value = []
  text.value = ''
  cards.value = []
  directives.value = []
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
    proposal: (card) => {
      cards.value.push(card)
    },
    directive: (d) => {
      directives.value.push(d)
    },
    done: () => emit('reload'),
    failed: (why) => {
      failure.value = why
    },
  })
})
onBeforeUnmount(() => close?.())
</script>

<template>
  <div aria-busy="true">
    <div class="max-w-3xl">
      <div class="mb-1 flex flex-wrap items-center gap-x-2 text-xs text-muted-foreground">
        <span v-if="message.cause">{{ turnCause(message) }}</span>
        <span v-if="!failure" class="inline-flex items-center gap-1 text-muted-foreground"
          ><LoaderCircle class="size-3 animate-spin motion-reduce:animate-none" /> {{ message.cause === 'said' ? 'answering…' : 'reading…' }}</span
        >
      </div>
      <div v-if="tools.length" class="mb-2 flex flex-wrap gap-1.5">
        <span
          v-for="(c, i) in tools"
          :key="i"
          class="rounded-sm border border-border bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground"
          >{{ c }}</span
        >
      </div>
      <ReadRecords v-if="message.read?.length" :lines="message.read" />
      <p v-if="text" class="text-sm leading-relaxed wrap-anywhere whitespace-pre-wrap">{{ text }}</p>
      <WouldDirect v-if="directives.length" :directives="directives" />
      <div v-if="cards.length" class="mt-3 space-y-2">
        <ProposalCard
          v-for="p in cards"
          :key="p.id"
          :eng="eng"
          :card="p"
          @decided="emit('decided', $event)"
          @edit="emit('edit', $event)"
        />
      </div>
      <div v-if="failure" class="mt-2 flex flex-wrap items-center gap-3 rounded-md border border-bad/45 px-3 py-2 text-sm text-bad">
        <span class="flex-1">{{ failure }}</span>
        <Button size="sm" variant="outline" @click="emit('reload')">Reload the conversation</Button>
      </div>
    </div>
  </div>
</template>
