<script setup lang="ts">
// One pending gate, whole, with its answers, the same wherever it stands. An answer names the opening and the ledger the
// card was drawn from, so it decides no other gate, nor this one once it was decided, closed or opened again, nor one of a
// ledger made anew under the engagement's name. A gate that is answered already, and waits for the coordinator's pass,
// takes no other answer. The slot stands under the answers.
import { useElementSize, useWindowSize } from '@vueuse/core'
import { computed, ref, useId, useTemplateRef } from 'vue'
import { RouterLink } from 'vue-router'
import { Button } from '@/components/ui/button'
import { Chip, Command, FIELD, Prose } from '@/components/ui/list'
import { command, type EngRef } from '@/lib/api'
import { confirmAction } from '@/lib/confirm'
import { capital } from '@/lib/format'
import type { Gate, GateOption } from '@/lib/types'
import { boundTo, gateTitle } from '@/lib/words'
import GateCovers from './GateCovers.vue'

const props = defineProps<{ gate: Gate; eng: EngRef; showEngagement?: boolean }>()
const emit = defineEmits<{ decided: [message: string] }>()

const note = ref('')
const busy = ref(false)
const error = ref<string | null>(null)
const text = computed(() => note.value.trim())
const takesText = computed(() => !!props.gate.answers?.some((a) => a.note))
/** The answer that is his text alone, which `Yes` and `No` give in a word. */
const free = computed(() => props.gate.answers?.find((a) => a.id === 'answer' && a.note))
const others = computed(() => (props.gate.answers ?? []).filter((a) => a !== free.value))
/** The word on the button of answer `a`. A choice that the asker worded stands as he wrote it. */
const label = (a: GateOption) => (props.gate.ask === 'choice' ? a.label : capital(a.label))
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

function decide(a: GateOption, said = text.value) {
  const bound = { ...boundTo(props.gate), note: said }
  return props.gate.options?.length ? run('answer', { ...bound, option: a.id }, a) : run(a.id, bound, a)
}

/** Runs a command, once more with his confirmation where the server asks for one, on what answer `a` does. */
async function run(slug: string, args: Record<string, unknown>, a?: GateOption) {
  busy.value = true
  error.value = null
  let r = await command(props.eng, slug, args)
  const asks = r.status === 428 && a
  const sure = asks && (await confirmAction(label(a), `${capital(a.effect)}.`, label(a)))
  if (sure) r = await command(props.eng, slug, args, 'yes')
  busy.value = false
  if (r.ok) emit('decided', r.message)
  else if (!asks || sure) error.value = r.message
}
</script>

<template>
  <article ref="card" class="relative overflow-hidden rounded-lg border border-primary/50 bg-card glow" :aria-labelledby="`${id}-title`">
    <div class="hazard absolute inset-y-0 left-0 w-1" />
    <div class="space-y-4 py-4 pr-5 pl-6">
      <header class="flex flex-wrap items-center gap-x-3 gap-y-1.5">
        <h3 :id="`${id}-title`" class="text-[13px] font-semibold wrap-anywhere text-primary">
          <template v-if="gate.asker === 'planner'">The planner asks</template>
          <template v-else-if="gate.asker === 'worker'">The worker on <span class="font-mono">{{ gate.handler }}</span> asks</template>
          <template v-else
            >The run asks<template v-if="gate.handler !== 'coordinator'"> about <span class="font-mono">{{ gate.handler }}</span></template></template
          >
          <span v-if="gate.ask !== 'question'" class="font-normal text-muted-foreground"> · {{ gateTitle(gate) }}</span>
        </h3>
        <Chip v-if="gate.holds_run" tone="warn">Holds the run</Chip>
        <RouterLink v-if="showEngagement" :to="`/e/${eng.type}/${eng.slug}`" class="ml-auto text-[13px] font-medium hover:text-primary">{{ eng.slug }}</RouterLink>
      </header>

      <div>
        <p class="max-w-[80ch] text-base leading-relaxed wrap-anywhere">{{ gate.text }}</p>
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
      <div v-else :id="id" ref="foot" role="group" aria-label="Your answer" class="flex flex-wrap items-center gap-2">
        <template v-if="free">
          <Command label="Yes" says="Sends “Yes” as your answer" plain variant="default" :disabled="busy || !!text" @press="decide(free, 'Yes')" />
          <Command label="No" says="Sends “No” as your answer" plain :disabled="busy || !!text" @press="decide(free, 'No')" />
        </template>
        <template v-else>
          <Command
            v-for="(a, i) in others"
            :key="a.id"
            class="w-full"
            :label="label(a)"
            :says="a.effect"
            :plain="a.plain"
            :variant="i ? 'outline' : 'default'"
            :disabled="busy || (a.note && !text)"
            @press="decide(a)"
          />
        </template>
        <input
          ref="box"
          v-model="note"
          :placeholder="takesText ? 'Write your answer' : 'Add a note (optional)'"
          :aria-label="takesText ? 'Your answer' : 'A note with your answer, optional'"
          :class="[FIELD, 'min-w-0 flex-1 basis-56']"
        />
        <template v-if="free">
          <Command label="Send" :says="capital(free.effect)" plain :disabled="busy || !text" @press="decide(free)" />
          <Command v-for="a in others" :key="a.id" :label="label(a)" :says="capital(a.effect)" plain variant="ghost" class="text-muted-foreground" :disabled="busy" @press="decide(a)" />
        </template>
      </div>
      <p v-if="error" class="text-sm text-bad" role="alert">{{ error }}</p>
      <slot />
    </div>
  </article>
</template>
