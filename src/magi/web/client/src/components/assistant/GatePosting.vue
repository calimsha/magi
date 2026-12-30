<script setup lang="ts">
// A gate the run posted in the planner's thread, with a card for each answer. A press on one sends only the card's id,
// and the server runs the card once. An option answered in words has no card: it leads to Needs you.
import { computed, ref } from 'vue'
import { RouterLink } from 'vue-router'
import GateCovers from '@/components/magi/GateCovers.vue'
import { Command, Fact, Facts, Prose } from '@/components/ui/list'
import { say } from '@/lib/act'
import type { EngRef } from '@/lib/api'
import { approveCard, reason, type Decision, type Message, type Proposal } from '@/lib/assistant'

const props = defineProps<{ eng: EngRef; message: Message }>()
const emit = defineEmits<{ decided: [r: Decision] }>()

const cards = computed(() => props.message.proposals ?? [])
const buttons = computed(() =>
  (props.message.answers ?? []).flatMap((a, i) => {
    const p = cards.value.find((c) => (c.slug === 'answer' ? c.option : c.slug) === a.id)
    return p?.state === 'open' ? [{ p, label: a.label, says: a.effect, primary: i === 0 }] : []
  }),
)
const inWords = computed(() => (props.message.answers ?? []).filter((a) => a.note))
// an approved card is the operator's answer, which a pass of the coordinator applies, so no other is offered then
const waiting = computed(
  () => !props.message.decided && !cards.value.some((p) => p.state === 'approved') && cards.value.some((p) => p.state === 'open'),
)
const ran = computed(() => cards.value.find((p) => p.state === 'approved' || p.state === 'refused'))
const busy = ref(false)

async function decide(p: Proposal) {
  busy.value = true
  try {
    emit('decided', await approveCard(props.eng, p.id))
  } catch (e) {
    say(`Decision failed: ${reason(e)}`, true)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="max-w-3xl space-y-3">
    <p class="text-base leading-relaxed wrap-anywhere">{{ message.text }}</p>
    <GateCovers v-if="!message.decided" :covers="message.covers" />
    <Facts v-else-if="message.covers?.length">
      <Fact v-for="(c, i) in message.covers" :key="i" :label="c.label"><Prose :text="c.value" /></Fact>
    </Facts>
    <p v-if="ran?.result" :class="['text-sm wrap-anywhere whitespace-pre-wrap', ran.state === 'refused' ? 'text-bad' : 'text-foreground/90']">
      {{ ran.result }}
    </p>
    <p v-if="message.note" class="text-sm text-warn">{{ message.note }}</p>
    <footer v-if="waiting" class="space-y-2">
      <Command
        v-for="b in buttons"
        :key="b.p.id"
        :label="b.label"
        :says="b.says"
        :variant="b.primary ? 'default' : 'outline'"
        :disabled="busy"
        @press="decide(b.p)"
      />
      <p v-for="o in inWords" :key="o.id" class="text-[13px] text-muted-foreground">
        <RouterLink :to="`/e/${eng.type}/${eng.slug}`" class="font-medium text-primary hover:underline">{{ o.label }} in Needs you</RouterLink>, where its
        text is written: {{ o.effect }}
      </p>
    </footer>
  </div>
</template>
