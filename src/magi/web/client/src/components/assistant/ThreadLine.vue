<script setup lang="ts">
// One line of the thread, which opens in place onto its record. A line that waits for the operator or is still written
// stands open, and stays open once it is settled.
import { ChevronRight } from '@lucide/vue'
import { computed, nextTick, ref, shallowRef, useTemplateRef, watch } from 'vue'
import MessageItem from '@/components/assistant/MessageItem.vue'
import { Chip, type ChipText } from '@/components/ui/list'
import type { EngRef } from '@/lib/api'
import { loadRecord, reason, type CardState, type Decision, type Message, type ThreadLine } from '@/lib/assistant'
import { plural } from '@/lib/format'
import { gateTitle, word } from '@/lib/words'

/** `fresh`: it answers what the operator just sent, so it starts open. */
const props = defineProps<{ eng: EngRef; line: ThreadLine; fresh?: boolean }>()
const emit = defineEmits<{ toggled: [open: boolean]; decided: [r: Decision]; edit: [line: string]; reload: [] }>()

const row = useTemplateRef<HTMLElement>('row')
const open = ref(props.line.whole || !!props.fresh)
const records = shallowRef<Message[]>([])
const failure = ref('')

async function load() {
  try {
    records.value = await loadRecord(props.eng, props.line.id)
    failure.value = ''
  } catch (e) {
    failure.value = reason(e)
  }
}
watch(
  () => props.line,
  (line, was) => {
    if (line.whole) {
      records.value = [line as ThreadLine & Message]
      open.value = true
    } else if (open.value && (!was || was.whole)) void load()
  },
  { immediate: true },
)

async function toggle() {
  open.value = !open.value
  emit('toggled', open.value)
  if (!open.value || records.value.length) return
  await load()
  await nextTick()
  row.value?.scrollIntoView({ block: 'nearest' })
}

function goTo(id: string) {
  const line = document.getElementById(`line-${id}`)
  line?.scrollIntoView()
  line?.focus({ preventScroll: true })
}

const WHO: Record<ThreadLine['role'], string> = {
  operator: 'You',
  command: 'You ran',
  result: 'Result',
  planner: 'Planner',
  gate: 'Ask',
  change: 'Changed',
}
const CARD: Record<CardState, ChipText['tone']> = { open: 'you', running: 'warn', approved: 'ok', dismissed: 'muted', refused: 'bad' }

const isAsk = computed(() => props.line.role === 'gate')
const title = computed(() => {
  const l = props.line
  if (isAsk.value) return gateTitle({ kind: l.kind ?? '', ask: l.ask })
  return l.name || (l.whole ? 'Reading…' : 'No answer in words')
})
const about = computed(() => {
  const l = props.line
  if (!isAsk.value) return l.result ?? ''
  return [l.target === 'coordinator' ? 'the whole run' : l.target, l.whole ? '' : l.name].filter(Boolean).join(' · ')
})
const chips = computed<ChipText[]>(() => {
  const l = props.line
  const out: (ChipText | false | undefined)[] = [
    l.waiting && { text: 'waits for the next turn', tone: 'warn' },
    l.from_card && { text: 'from a card', tone: 'muted' },
    l.ok !== undefined && (l.ok ? { text: 'done', tone: 'ok' } : { text: 'not done', tone: 'bad' }),
    !!l.reads && { text: `read ${plural(l.reads, 'record')}`, tone: 'muted' },
    !!l.directs && { text: plural(l.directs, 'direction'), tone: 'ok' },
    !!l.aside && { text: `${l.aside} not applied`, tone: 'muted' },
    l.picture && { text: 'updated its notes', tone: 'muted' },
    ...Object.entries(l.cards ?? {}).map(([s, n]): ChipText => ({ text: `${plural(n, 'card')} ${word('proposal', s).toLowerCase()}`, tone: CARD[s as CardState] })),
    l.failed && { text: 'no answer', tone: 'bad' },
    !!l.repeats?.length && { text: `asked ${l.repeats.length + 1} times`, tone: 'muted' },
    isAsk.value && (l.decided ? { text: l.decided, tone: l.decided === 'approved' ? 'ok' : 'muted' } : { text: 'not decided', tone: 'you' }),
  ]
  return out.filter((c): c is ChipText => !!c)
})
const when = computed(() => props.line.ts?.slice(5, 16).replace('T', ' ') ?? '')
</script>

<template>
  <article
    :id="`line-${line.id}`"
    ref="row"
    tabindex="-1"
    :data-role="line.role"
    :class="['border-t border-border outline-none first:border-t-0', line.whole && isAsk && 'shadow-[inset_3px_0_0_var(--primary)]']"
  >
    <component
      :is="line.whole ? 'div' : 'button'"
      :type="line.whole ? undefined : 'button'"
      :aria-expanded="line.whole ? undefined : open"
      :class="[
        'grid min-h-10 w-full grid-cols-[14px_84px_64px_minmax(0,1fr)_auto] items-center gap-x-2.5 px-3 py-1 text-left text-sm',
        !line.whole && 'hover:bg-muted/55 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring',
      ]"
      v-on="line.whole ? {} : { click: toggle }"
    >
      <ChevronRight v-if="!line.whole" :class="['size-3.5 text-muted-foreground', open && 'rotate-90']" />
      <span v-else />
      <span class="text-xs text-muted-foreground tabular-nums" :title="line.ts ?? undefined">{{ when }}</span>
      <span class="text-[13px] text-muted-foreground">{{ WHO[line.role] }}</span>
      <span class="flex min-w-0 items-baseline gap-2">
        <span
          :class="[
            isAsk ? 'max-w-[45%] shrink-0 truncate font-medium' : about ? 'max-w-[60%] shrink-0 truncate' : 'min-w-0 truncate',
            line.role === 'command' && 'font-mono text-[13px]',
          ]"
          :title="title"
          >{{ title }}</span
        >
        <span v-if="about" class="min-w-0 truncate text-[13px] text-muted-foreground" :title="about">{{ about }}</span>
      </span>
      <span v-if="chips.length" class="flex max-w-[420px] flex-wrap justify-end gap-x-1.5 gap-y-1">
        <Chip v-for="c in chips" :key="c.text" :tone="c.tone">{{ c.text }}</Chip>
      </span>
    </component>
    <div v-if="open" class="space-y-3 pt-1 pr-3 pb-4 pl-[50px]">
      <p v-if="failure" class="text-sm text-bad">{{ failure }}</p>
      <p v-else-if="!records.length" class="text-sm text-muted-foreground">Loading…</p>
      <MessageItem
        v-for="m in records"
        :key="m.id"
        :eng="eng"
        :message="m"
        @decided="$emit('decided', $event)"
        @edit="$emit('edit', $event)"
        @reload="$emit('reload')"
      />
      <button v-for="id in line.read_by" :key="id" type="button" class="block text-[13px] text-primary hover:underline" @click="goTo(id)">
        The planner's reading of this ask
      </button>
      <section v-if="line.repeats?.length">
        <h3 class="mb-1 text-xs font-semibold text-muted-foreground">Asked before, in the same words</h3>
        <div class="rounded-md border border-border">
          <ThreadLine v-for="l in line.repeats" :key="l.id" :eng="eng" :line="l" @toggled="$emit('toggled', $event)" />
        </div>
      </section>
    </div>
  </article>
</template>
