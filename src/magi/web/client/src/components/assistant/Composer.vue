<script setup lang="ts">
// The input of the Planner tab. A line that starts with `/` is a typed command, any other text a message to the
// planner. It completes commands, their arguments and `@` mentions.
import { ArrowUp } from '@lucide/vue'
import { computed, nextTick, onMounted, ref, watch } from 'vue'
import { Button } from '@/components/ui/button'
import { candidatesOf, type Candidate } from '@/lib/actions'
import { engPath, get, type EngRef } from '@/lib/api'
import {
  mentionAt,
  mentionPicks,
  mentionsOf,
  paletteOf,
  suggest,
  typedLine,
  type Actions,
  type Mention,
  type PaletteCommand,
  type Suggestion,
} from '@/lib/assistant'
import { cn, useDebounced } from '@/lib/utils'

/** `question`: one of the planner's waits for the operator. `note`: why no message is taken or answered now, while a `/`
 * line still runs; what follows its first line is told in smaller type. */
const props = withDefaults(defineProps<{ eng: EngRef; busy: boolean; question?: boolean; note?: string }>(), { note: '' })
const says = computed(() => (props.question ? 'Answer the planner’s question, or write something else' : 'Answer, ask, or tell the planner something'))
const text = defineModel<string>({ default: '' })
const emit = defineEmits<{ send: [text: string] }>()

const input = ref<HTMLTextAreaElement | null>(null)
const cmds = ref<PaletteCommand[]>([])
const hits = ref<Mention[]>([])
const caret = ref(0)
const sel = ref(0)
const open = ref(false)

function autosize() {
  const el = input.value
  if (!el) return
  el.style.height = 'auto'
  el.style.height = `${Math.min(el.scrollHeight, 240)}px`
}
watch(text, () => void nextTick(autosize))
onMounted(autosize)

// the palette's commands, read again at most every 5 s
let loadedAt = 0
async function loadActions() {
  if (Date.now() - loadedAt < 5000) return
  loadedAt = Date.now()
  try {
    cmds.value = paletteOf(await get<Actions>(`${engPath(props.eng)}/actions`))
  } catch {
    loadedAt = 0
  }
}
onMounted(() => void loadActions())

// what the arguments of the command being typed may name, read again when one of them is typed
const held = ref<Record<string, Candidate[]>>({})
const naming = computed(() => {
  const t = typedLine(text.value, cmds.value)
  return t?.cmd.slug ? { slug: t.cmd.slug, given: t.given } : null
})
let asked = 0
watch(
  () => JSON.stringify(naming.value),
  async () => {
    const [n, x] = [++asked, naming.value]
    const got = x ? await candidatesOf(props.eng, x, x.given).catch(() => ({})) : {}
    if (n === asked) held.value = got
  },
)

// the mentions of the `@` token under the caret; an answer that a later keystroke made old is dropped
let seq = 0
const ask = useDebounced(async (q: string, n: number) => {
  try {
    const found = await mentionsOf(props.eng, q)
    if (n === seq) hits.value = found.slice(0, 12)
  } catch {
    /* the next keystroke asks again */
  }
}, 120)
const lookup = (q: string) => ask(q, ++seq)

const items = computed<Suggestion[]>(() => {
  const s = suggest(text.value, cmds.value, held.value)
  if (s.length) return s
  const at = mentionAt(text.value, caret.value)
  return at ? mentionPicks(text.value, at, hits.value) : []
})
const current = computed(() => (items.value.length ? Math.min(sel.value, items.value.length - 1) : -1))
const shown = computed(() => open.value && items.value.length > 0)

function track() {
  caret.value = input.value?.selectionStart ?? text.value.length
  const at = mentionAt(text.value, caret.value)
  if (at) {
    lookup(at.q)
  } else {
    hits.value = []
    seq += 1
  }
}
function onInput() {
  sel.value = 0
  open.value = true
  track()
  autosize()
}

async function accept(i: number) {
  const it = items.value[i]
  const fill = it?.fill
  if (!it || fill === null || fill === undefined) return
  text.value = fill
  await nextTick()
  const at = it.caret ?? fill.length
  input.value?.setSelectionRange(at, at)
  input.value?.focus()
  sel.value = 0
  open.value = true
  track()
}

function submit() {
  const t = text.value.trim()
  if (!t || props.busy) return
  open.value = false
  emit('send', t)
  input.value?.focus()
}

function onKeydown(e: KeyboardEvent) {
  if (e.isComposing) return
  const n = items.value.length
  if (shown.value && e.key === 'ArrowDown') {
    sel.value = (current.value + 1) % n
    e.preventDefault()
  } else if (shown.value && e.key === 'ArrowUp') {
    sel.value = (current.value - 1 + n) % n
    e.preventDefault()
  } else if (shown.value && e.key === 'Tab' && !e.shiftKey) {
    void accept(current.value)
    e.preventDefault()
  } else if (e.key === 'Escape') {
    open.value = false
  } else if (e.key === 'Enter' && !e.shiftKey) {
    e.preventDefault()
    // a highlighted suggestion completes the line, unless the line is that already or the suggestion cannot be typed
    const it = items.value[current.value]
    if (shown.value && it && it.fill !== null && text.value.trim() !== it.fill.trim()) {
      void accept(current.value)
      return
    }
    submit()
  }
}

function onFocus() {
  open.value = true
  void loadActions()
  track()
}
function onBlur() {
  setTimeout(() => (open.value = false), 120)
}

defineExpose({ focus: () => input.value?.focus({ preventScroll: true }) })
</script>

<template>
  <form class="relative" autocomplete="off" @submit.prevent="submit">
    <div
      v-if="shown"
      class="absolute inset-x-0 bottom-full z-20 mb-2 max-h-72 overflow-y-auto rounded-lg border border-border bg-popover p-1 shadow-lg"
      role="listbox"
    >
      <button
        v-for="(it, i) in items"
        :key="i"
        type="button"
        role="option"
        :aria-selected="i === current"
        :class="cn('flex w-full items-baseline gap-3 rounded-md px-3 py-1.5 text-left', i === current && 'bg-muted', it.off && 'opacity-50')"
        @mousedown.prevent="accept(i)"
      >
        <span class="shrink-0 font-mono text-sm font-medium">{{ it.label }}</span>
        <span class="min-w-0 truncate text-xs text-muted-foreground">{{ it.hint }}</span>
      </button>
    </div>
    <p v-if="note" class="mb-2 rounded-md border border-border bg-muted/50 px-3 py-2 text-sm text-foreground/85" role="note">
      {{ note.split('\n')[0] }}
      <span v-if="note.includes('\n')" class="block text-xs text-muted-foreground">{{ note.slice(note.indexOf('\n') + 1) }}</span>
    </p>
    <div class="flex items-end gap-2 rounded-3xl border border-input bg-card py-2 pr-2 pl-4 transition-colors focus-within:border-ring">
      <textarea
        ref="input"
        v-model="text"
        rows="1"
        required
        :aria-label="`${says}; a line that starts with / runs a command, @ names a target or a finding`"
        :placeholder="says"
        class="max-h-60 min-h-9 min-w-0 flex-1 resize-none bg-transparent py-1.5 text-base outline-none placeholder:truncate placeholder:text-faint sm:text-[15px]"
        @input="onInput"
        @keydown="onKeydown"
        @keyup="track"
        @click="track"
        @focus="onFocus"
        @blur="onBlur"
      />
      <Button type="submit" size="icon-lg" class="rounded-full" aria-label="Send" title="Send (Enter; Shift+Enter breaks the line)" :disabled="busy || !text.trim()"><ArrowUp class="size-5" /></Button>
    </div>
  </form>
</template>
