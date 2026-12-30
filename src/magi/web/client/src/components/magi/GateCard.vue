<script setup lang="ts">
// One pending gate, whole, with its answers. An answer names the opening and the ledger the card was drawn from, so it
// decides no other gate, nor this one once it was decided, closed or opened again, nor one of a ledger made anew under
// the engagement's name. A gate that is answered already, and waits for the coordinator's pass, takes no other answer.
import { useElementSize, useWindowSize } from '@vueuse/core'
import { computed, ref, useId, useTemplateRef } from 'vue'
import { RouterLink } from 'vue-router'
import { Button } from '@/components/ui/button'
import { Chip, Command, FIELD, Prose } from '@/components/ui/list'
import { command, type EngRef } from '@/lib/api'
import type { Gate, GateOption } from '@/lib/types'
import { boundTo, gateTitle } from '@/lib/words'
import GateCovers from './GateCovers.vue'

const props = defineProps<{ gate: Gate; eng: EngRef; showEngagement?: boolean }>()
const emit = defineEmits<{ decided: [message: string] }>()

const note = ref('')
const busy = ref(false)
const error = ref<string | null>(null)
const answers = computed(() => props.gate.answers ?? [])
const takesText = computed(() => answers.value.some((a) => a.note))
const target = computed(() => (props.gate.handler === 'coordinator' ? 'the whole run' : props.gate.handler))
const context = computed(() => props.gate.ctx)
/** The leads the planner named as worth a look. */
const worth = computed(() => Object.keys(props.gate.facts?.worth ?? {}))

// ---- a card longer than the window leads to its answers from under its step
const id = useId()
const { height } = useElementSize(useTemplateRef<HTMLElement>('card'))
const { height: view } = useWindowSize()
const foot = useTemplateRef<HTMLElement>('foot')
const box = useTemplateRef<HTMLInputElement>('box')
function toAnswers() {
  foot.value?.scrollIntoView({ block: 'center' })
  box.value?.focus({ preventScroll: true })
}

async function decide(a: GateOption) {
  if (a.note && !note.value.trim()) {
    error.value = `Write your text in the note first: ${a.label} takes it.`
    return
  }
  const bound = { ...boundTo(props.gate), note: note.value }
  await (props.gate.options?.length ? run('answer', { ...bound, option: a.id }) : run(a.id, bound))
}

async function run(slug: string, args: Record<string, unknown>) {
  busy.value = true
  error.value = null
  const r = await command(props.eng, slug, args)
  busy.value = false
  if (r.ok) emit('decided', r.message)
  else error.value = r.message
}
</script>

<template>
  <article ref="card" class="relative overflow-hidden rounded-lg border border-primary/50 bg-card glow" :aria-labelledby="`${id}-title`">
    <div class="hazard absolute inset-y-0 left-0 w-1" />
    <div class="space-y-4 py-4 pr-5 pl-6">
      <header>
        <div class="flex flex-wrap items-center gap-x-3 gap-y-1.5">
          <h3 :id="`${id}-title`" class="display text-sm font-semibold text-primary">{{ gateTitle(gate) }}</h3>
          <Chip v-if="gate.holds_run" tone="warn">Holds the run</Chip>
        </div>
        <p class="mt-1 text-[13px] text-muted-foreground">
          <template v-if="showEngagement">
            <RouterLink :to="`/e/${eng.type}/${eng.slug}`" class="font-medium text-foreground hover:text-primary">{{ eng.slug }}</RouterLink> ·
          </template>
          <span class="font-mono wrap-anywhere">{{ target }}</span>
        </p>
      </header>

      <div>
        <p class="max-w-[80ch] text-base leading-relaxed wrap-anywhere">{{ gate.next_step }}</p>
        <a v-if="height > view && !gate.answered" :href="`#${id}`" class="mt-1 inline-block text-[13px] text-primary hover:underline" @click.prevent="toAnswers"
          >Go to the answers</a
        >
      </div>

      <GateCovers :covers="gate.covers" />

      <div v-if="worth.length && !gate.answered" class="flex flex-wrap items-center gap-2">
        <Button v-for="lead in worth" :key="lead" variant="outline" size="sm" :disabled="busy" @click="run('lead-settle', { lead })">Settle the host of {{ lead }}</Button>
        <span class="text-[13px] text-muted-foreground">One scout goes to that host and settles every open lead of it: this ask is withdrawn until it is done.</span>
      </div>

      <div v-if="context?.objective || context?.last_summary" class="space-y-2">
        <Prose v-if="context.objective" by="What the worker was doing" :text="context.objective" whole />
        <Prose v-if="context.last_summary" by="Its last report" :text="context.last_summary" />
      </div>

      <p v-if="gate.answered" class="text-sm text-ok">
        You answered “{{ gate.answered }}”: the coordinator's next pass applies it, or the next run's first one while none is live.
      </p>
      <div v-else :id="id" ref="foot" role="group" aria-label="Your answer" class="space-y-2 border-t border-border pt-4">
        <input
          ref="box"
          v-model="note"
          :placeholder="takesText ? 'Your answer for the worker' : 'Add a note for the worker (optional)'"
          :aria-label="takesText ? 'Your answer for the worker' : 'A note for the worker'"
          :class="[FIELD, 'mb-1 w-full']"
        />
        <Command
          v-for="(a, i) in answers"
          :key="a.id"
          :label="a.label"
          :says="a.effect"
          :variant="i ? 'outline' : 'default'"
          :disabled="busy"
          @press="decide(a)"
        />
      </div>
      <p v-if="error" class="text-sm text-bad" role="alert">{{ error }}</p>
    </div>
  </article>
</template>
