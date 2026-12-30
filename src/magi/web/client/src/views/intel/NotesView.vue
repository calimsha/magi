<script setup lang="ts">
// Intel › Notes: the notes of the run and of the operator, newest first, with the form that adds one of the operator's.
import { computed, ref } from 'vue'
import { Button } from '@/components/ui/button'
import { FIELD, More, Prose } from '@/components/ui/list'
import { act } from '@/lib/act'
import type { IntelCounts, Note, NotesModel } from '@/lib/activity'
import { useEngagement } from '@/lib/engagement'
import { plural, stamp } from '@/lib/format'
import { readIntel, useIntel } from '@/lib/intel'
import { useHistory } from '@/lib/paging'

const emit = defineEmits<{ counts: [counts: IntelCounts] }>()
const { eng } = useEngagement()
const read = useIntel(
  useHistory<Note, NotesModel & { rows: Note[]; more?: boolean }>(async (before) => {
    const m = await readIntel<NotesModel>(eng, 'notes', { before })
    return { ...m, rows: m.notes }
  }),
  (n) => emit('counts', n),
)
const m = computed(() => read.data.value)
const left = computed(() => (m.value ? m.value.counts.notes - m.value.rows.length : 0))

const text = ref('')
const busy = ref(false)
const note = computed(() => m.value?.a.note)
async function add() {
  const said = text.value.trim()
  if (!said || busy.value || !note.value) return
  busy.value = true
  try {
    const r = await act(eng, 'note', { text: said }, { a: note.value })
    if (r?.ok) {
      text.value = ''
      await read.reload()
    }
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <slot name="segments" />
  <p v-if="read.error.value" class="mb-3 text-sm text-bad">{{ read.error.value }}</p>
  <p v-if="m" class="mb-3 text-sm font-semibold">{{ m.counts.notes ? `${plural(m.counts.notes, 'note')} in the journal, newest first.` : 'No note yet.' }}</p>
  <p v-else-if="!read.error.value" class="text-sm text-muted-foreground">Loading…</p>

  <form v-if="note" class="mb-3 flex flex-wrap items-center gap-3" @submit.prevent="add">
    <input v-model="text" type="text" placeholder="Write a note for the journal" aria-label="Note" :class="[FIELD, 'min-w-64 flex-1']" />
    <Button type="submit" :disabled="busy || !text.trim() || !note.available">Add note</Button>
    <span v-if="!note.available && note.reason" class="text-[13px] text-muted-foreground">{{ note.reason }}</span>
  </form>

  <div v-if="m?.rows.length" class="overflow-clip rounded-lg border border-border bg-card">
    <ul class="divide-y divide-border">
      <li v-for="(n, i) in m.rows" :key="`${n.seq}-${i}`" class="grid grid-cols-[8px_9rem_minmax(0,1fr)] items-baseline gap-x-2.5 px-3 py-2">
        <span role="img" :aria-label="n.category === 'operator' ? 'Yours' : 'The run\'s'" :class="['size-2 rounded-full', n.category === 'operator' ? 'bg-primary' : 'bg-muted-foreground']" />
        <span class="text-xs text-muted-foreground tabular-nums">{{ stamp(n.ts) }}</span>
        <Prose :text="n.text" />
      </li>
    </ul>
    <More v-if="left > 0" @press="read.more">Show older notes, {{ left }} left</More>
  </div>
</template>
