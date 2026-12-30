<script setup lang="ts">
// One action the planner proposed. Approving it sends only the card's id and a confirmation where one is asked: the
// server runs the command it stored, once. Changing it copies the line into the input, as an ordinary typed command.
import { Check, Pencil, X } from '@lucide/vue'
import { onMounted, ref, watch } from 'vue'
import NamedValues from '@/components/assistant/NamedValues.vue'
import GateCovers from '@/components/magi/GateCovers.vue'
import { Button } from '@/components/ui/button'
import { Chip, type ChipTone } from '@/components/ui/list'
import { say } from '@/lib/act'
import { candidatesOf, consequence, type Candidate } from '@/lib/actions'
import type { EngRef } from '@/lib/api'
import { approveCard, dismissCard, reason, type CardState, type Decision, type Proposal } from '@/lib/assistant'
import { confirmAction } from '@/lib/confirm'
import { cn } from '@/lib/utils'
import { word } from '@/lib/words'

const props = defineProps<{ eng: EngRef; card: Proposal }>()
const emit = defineEmits<{ decided: [r: Decision]; edit: [line: string] }>()

const shown = ref<Proposal>({ ...props.card })
watch(() => props.card, (c) => (shown.value = { ...c }))
const busy = ref(false)

const names = ref<Record<string, Candidate[]>>({})
onMounted(async () => {
  if (props.card.state !== 'open') return
  const given = Object.fromEntries(props.card.says.flatMap((x) => (typeof x.value === 'string' ? [[x.name, x.value]] : [])))
  names.value = await candidatesOf(props.eng, props.card, given).catch(() => ({}))
})

const TONE: Record<CardState, ChipTone> = { open: 'you', running: 'warn', approved: 'ok', dismissed: 'muted', refused: 'bad' }

async function approve() {
  const confirm = shown.value.level === 'confirm'
  if (confirm && !(await confirmAction(shown.value.label, `${shown.value.summary} ${consequence(shown.value)} It runs: ${shown.value.line}`, shown.value.label))) return
  busy.value = true
  try {
    const r = await approveCard(props.eng, shown.value.id, confirm ? 'yes' : undefined)
    shown.value = r.proposal
    emit('decided', r)
  } catch (e) {
    say(`Approve failed: ${reason(e)}`, true)
  } finally {
    busy.value = false
  }
}

async function dismiss() {
  busy.value = true
  try {
    const r = await dismissCard(props.eng, shown.value.id)
    shown.value = r.proposal
    emit('decided', { proposal: r.proposal, messages: [], claimed: false })
  } catch (e) {
    say(`Dismiss failed: ${reason(e)}`, true)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div :class="cn('rounded-xl border bg-card p-4 text-sm', shown.state === 'open' ? 'border-primary/40' : 'border-border')" :data-state="shown.state">
    <div class="flex flex-wrap items-center gap-2">
      <span class="text-xs font-medium text-muted-foreground">Proposed</span>
      <b class="font-semibold">{{ shown.label }}</b>
      <Chip :tone="TONE[shown.state]">{{ word('proposal', shown.state) }}</Chip>
    </div>
    <p class="mt-1 text-[13px] text-muted-foreground">{{ shown.summary }} {{ consequence(shown) }}</p>
    <NamedValues :values="shown.says" :names="names" class="mt-2" />
    <p v-if="shown.subject" class="mt-2 break-words text-foreground"><span class="text-foreground/70">Gate:</span> {{ shown.subject }}</p>
    <GateCovers :covers="shown.covers" class="mt-2" />
    <p v-if="shown.why" class="mt-2 text-muted-foreground"><span class="text-foreground/70">Why:</span> {{ shown.why }}</p>
    <details class="mt-2 text-[13px] text-muted-foreground">
      <summary class="w-fit cursor-pointer hover:text-foreground">As typed</summary>
      <code class="mt-1 block font-mono break-all text-code">{{ shown.line }}</code>
    </details>
    <p v-if="shown.result" :class="cn('mt-2 whitespace-pre-wrap', shown.state === 'refused' ? 'text-bad' : 'text-foreground/90')">
      {{ shown.result }}
    </p>
    <p v-if="shown.notice" class="mt-2 text-warn">{{ shown.notice }}</p>
    <div v-if="shown.state === 'open'" class="mt-3 flex flex-wrap gap-2">
      <Button size="sm" :disabled="busy" @click="approve"><Check /> Approve</Button>
      <Button
        size="sm"
        variant="outline"
        :disabled="busy"
        @click="emit('edit', shown.line)"
        ><Pencil /> Change it in the input</Button
      >
      <Button size="sm" variant="ghost" :disabled="busy" @click="dismiss"><X /> Dismiss</Button>
    </div>
  </div>
</template>
