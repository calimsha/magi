<script setup lang="ts">
// One line of the conversation, drawn by its role: the operator's messages and commands on the right, the planner's
// words on the left, what waits for his decision as a card, and everything else as a quiet line that opens in place. A
// fold is a quiet line that opens onto the lines it holds.
import { computed, ref, shallowRef, watch } from 'vue'
import GatePosting from '@/components/assistant/GatePosting.vue'
import LiveAnswer from '@/components/assistant/LiveAnswer.vue'
import QuietLine from '@/components/assistant/QuietLine.vue'
import Turn from '@/components/assistant/Turn.vue'
import { Chip } from '@/components/ui/list'
import type { EngRef } from '@/lib/api'
import { foldWords, holds, loadRecord, moment, reason, type Decision, type Message, type ThreadLine } from '@/lib/assistant'
import { plural } from '@/lib/format'
import { gateTitle, word } from '@/lib/words'

/** `fresh`: it answers what the operator just sent, so all of it shows. `aim`: the id of the record a link names. */
const props = defineProps<{ eng: EngRef; line: ThreadLine; fresh?: boolean; aim?: string }>()
const emit = defineEmits<{ toggled: [open: boolean]; decided: [r: Decision]; edit: [line: string]; reload: []; show: [id: string] }>()

const l = computed(() => props.line)
const message = computed(() => props.line as ThreadLine & Message)
const open = ref(!!props.fresh || (!!props.aim && holds(props.line, props.aim)))
watch(open, (now) => emit('toggled', now))
watch(
  () => props.aim,
  (id) => (open.value ||= !!id && holds(props.line, id)),
)
// a line he has open stays open within the fold that it becomes the first of
const kept = ref('')
watch(
  () => props.line.role,
  () => (kept.value = open.value ? props.line.id : ''),
)

// the records of a command or of a decided ask, read as it opens
const records = shallowRef<Message[]>([])
const failure = ref('')
watch(
  [open, () => props.line.whole],
  async ([now]) => {
    if (!now || props.line.whole || !['command', 'gate'].includes(props.line.role)) return
    try {
      records.value = await loadRecord(props.eng, props.line.id)
      failure.value = ''
    } catch (e) {
      failure.value = reason(e)
    }
  },
  { immediate: true },
)
const result = computed(() => records.value.find((r) => r.role === 'result')?.text ?? props.line.result ?? '')

const typed = computed(() => records.value.find((r) => r.role === 'command')?.text ?? props.line.name)

const about = computed(() => (l.value.target === 'coordinator' ? 'the whole run' : l.value.target))
const asked = computed(() => {
  const { kind, ask, repeats, decided, answer, name } = l.value
  const ruled = answer ? `You answered “${answer}”` : word('gate-settled', decided ?? '')
  if (!open.value) return [`${ruled}: ${name}`]
  return [ruled, `${gateTitle({ kind: kind ?? '', ask })}, ${about.value}`, ...(repeats?.length ? [`asked ${repeats.length + 1} times`] : [])]
})
const worked = computed(() => {
  const { count = 0, failures = 0 } = l.value
  return [`The planner worked ${plural(count, 'time')}`, ...(failures ? [`${failures} without an answer`] : [])]
})
const said = computed(() => (l.value.role === 'operator' || (l.value.role === 'command' && !l.value.from_card) ? 'You' : 'The planner'))
</script>

<template>
  <article :id="`line-${line.id}`" tabindex="-1" :data-role="line.role" :data-asks="line.asks || undefined" class="scroll-my-4 outline-none" :aria-label="`${said}, ${moment(line.ts ?? '')}`">
    <div v-if="line.role === 'operator'" class="ml-auto w-fit max-w-[85%] sm:max-w-[75%]" :title="line.ts ?? undefined">
      <p class="rounded-2xl bg-accent px-4 py-2 text-[15px] leading-relaxed wrap-anywhere whitespace-pre-wrap text-foreground">{{ line.text }}</p>
      <p v-if="line.waiting" class="mt-1 text-right text-[13px] text-warn">Waits for the next turn</p>
    </div>

    <QuietLine v-else-if="line.role === 'command' && line.from_card" v-model:open="open" :at="line.ts" :words="[`Ran ${line.name} from a card`]" :bad="!line.ok">
      <p :class="['text-[13px] wrap-anywhere whitespace-pre-wrap', !line.ok && 'text-bad']">{{ result }}</p>
    </QuietLine>
    <div v-else-if="line.role === 'command'" :title="line.ts ?? undefined">
      <p class="ml-auto w-fit max-w-[85%] rounded-2xl bg-accent px-4 py-2 font-mono text-[13px] leading-relaxed wrap-anywhere whitespace-pre-wrap text-foreground sm:max-w-[75%]">{{ typed }}</p>
      <div class="mt-2 text-sm">
        <Chip v-if="!line.ok" tone="bad" class="mb-1">Not done</Chip>
        <p :class="['leading-relaxed wrap-anywhere whitespace-pre-wrap', line.ok ? 'text-foreground/90' : 'text-bad']">{{ result }}</p>
        <p v-if="failure" class="text-bad">{{ failure }}</p>
        <button v-if="!open && (line.result?.endsWith('…') || line.name.endsWith('…'))" type="button" class="mt-1 text-[13px] text-primary hover:underline max-sm:min-h-9" @click="open = true">Show all</button>
      </div>
    </div>

    <LiveAnswer
      v-else-if="line.state === 'pending'"
      :eng="eng"
      :message="message"
      @decided="emit('decided', $event)"
      @edit="emit('edit', $event)"
      @reload="emit('reload')"
    />
    <Turn v-else-if="line.role === 'planner'" :eng="eng" :line="line" :aim="aim" @toggled="emit('toggled', $event)" @decided="emit('decided', $event)" @edit="emit('edit', $event)" />

    <Turn v-else-if="line.role === 'worked' && line.count === 1" :eng="eng" :line="line.turns![0]!" :aim="aim" @toggled="emit('toggled', $event)" />
    <QuietLine v-else-if="line.role === 'worked'" v-model:open="open" :words="worked" :at="line.ts">
      <p v-if="line.count! > line.turns!.length" class="mb-2 text-[13px] text-muted-foreground">The newest {{ line.turns!.length }}</p>
      <ol class="space-y-1.5">
        <li v-for="t in line.turns" :id="`line-${t.id}-turn`" :key="t.id"><Turn :eng="eng" :line="t" :aim="aim" @toggled="emit('toggled', $event)" /></li>
      </ol>
    </QuietLine>
    <QuietLine v-else-if="line.role === 'fold'" v-model:open="open" :words="[foldWords(line.lines)]" :at="line.ts" :since="line.since">
      <div class="space-y-1.5">
        <ThreadLine
          v-for="x in line.lines"
          :id="`line-${x.id}-in`"
          :key="x.id"
          :eng="eng"
          :line="x"
          :fresh="x.id === kept"
          :aim="aim"
          @toggled="emit('toggled', $event)"
          @decided="emit('decided', $event)"
          @edit="emit('edit', $event)"
        />
      </div>
    </QuietLine>

    <template v-else-if="line.role === 'gate'">
      <section v-if="line.whole" :class="['rounded-xl border bg-card p-4', line.asks ? 'border-primary/40' : 'border-border']" :aria-label="gateTitle({ kind: line.kind ?? '', ask: line.ask })">
        <h3 class="mb-1.5 text-[13px] font-semibold text-primary">{{ gateTitle({ kind: line.kind ?? '', ask: line.ask }) }}<span class="font-normal text-muted-foreground">, {{ about }}</span></h3>
        <GatePosting :eng="eng" :message="message" @decided="emit('decided', $event)" />
        <button v-if="line.read_by?.length" type="button" class="mt-3 block text-[13px] text-primary hover:underline max-sm:min-h-9" @click="emit('show', line.read_by.at(-1)!)">
          What the planner made of it
        </button>
      </section>
      <QuietLine v-else v-model:open="open" :words="asked" :at="line.ts">
        <p v-if="failure" class="text-sm text-bad">{{ failure }}</p>
        <GatePosting v-for="m in records" :key="m.id" :eng="eng" :message="m" @decided="emit('decided', $event)" />
        <div v-if="line.repeats?.length" class="mt-3 space-y-1.5">
          <h4 class="text-xs font-semibold text-muted-foreground">Asked before, in the same words</h4>
          <ThreadLine v-for="r in line.repeats" :key="r.id" :eng="eng" :line="r" @toggled="emit('toggled', $event)" />
        </div>
      </QuietLine>
    </template>

    <p v-else class="text-[13px] wrap-anywhere text-faint" aria-live="off">
      <span v-if="line.ts" class="mr-2 tabular-nums">{{ line.ts.slice(11, 16) }}</span>{{ line.name }}
    </p>
  </article>
</template>
