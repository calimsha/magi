<script setup lang="ts">
// engagement.yaml and brief.md as text. The page asks `dirty()` before it leaves, so that unsaved text is never dropped
// silently.
import { FileText, X } from '@lucide/vue'
import { ref, useTemplateRef, watch } from 'vue'
import RawEditor from '@/components/settings/RawEditor.vue'
import { Button } from '@/components/ui/button'
import { say } from '@/lib/act'
import { engPath, get } from '@/lib/api'
import { confirmAction } from '@/lib/confirm'
import { useEngagement } from '@/lib/engagement'
import { readEditor, saveEditor, type Editor } from '@/lib/settings'

const emit = defineEmits<{ changed: [] }>()
const { eng, signals } = useEngagement()

const FILE: Record<Editor, string> = { engagement: 'engagement.yaml', brief: 'brief.md' }
const editor = ref<{ which: Editor; text: string } | null>(null)
const problems = ref<string[]>([])
const busy = ref(false)
const rev = ref(0) // bumped each time a file is opened, so an editor reopened after a discard starts from the file
const boxEl = useTemplateRef<HTMLElement>('box')

/** Whether the open editor holds text that is not saved. */
function dirty(): boolean {
  const text = boxEl.value?.querySelector('textarea')
  return !!editor.value && !!text && text.value !== editor.value.text
}
defineExpose({ dirty })

/** Whether the open editor may be replaced or closed: it holds nothing unsaved, or the operator drops it. */
async function release(): Promise<boolean> {
  const cur = editor.value
  if (!cur || !dirty()) return true
  return confirmAction('Discard your edits?', `${FILE[cur.which]} has edits you have not saved.`, 'Discard')
}

async function open(which: Editor) {
  if (!(await release())) return
  try {
    editor.value = await readEditor(eng, which)
    problems.value = []
    rev.value++
  } catch (e) {
    say(e instanceof Error ? e.message : String(e), true)
  }
}

async function close() {
  if (!(await release())) return
  editor.value = null
  problems.value = []
}

async function save(text: string) {
  const cur = editor.value
  if (!cur || busy.value) return
  busy.value = true
  try {
    const out = await saveEditor(eng, cur.which, text, cur.text)
    if (!out.ok) {
      problems.value = out.stale
        ? [`${FILE[cur.which]} changed on disk since you opened it: nothing was written. Copy your edits, close and reopen the file to edit the current version.`]
        : out.problems.length ? out.problems : [out.message]
      return
    }
    problems.value = []
    say(out.message || `${FILE[cur.which]} saved`)
    editor.value = { which: cur.which, text }
    emit('changed')
    editor.value = await readEditor(eng, cur.which) // the file as it is on disk now
  } finally {
    busy.value = false
  }
}

// The brief as the ledger shows it, read only while its fold is open.
const ledgerOpen = ref(false)
const ledgerText = ref<string | null>(null)
const ledgerError = ref<string | null>(null)
async function readLedger() {
  try {
    const r = await get<{ text: string } | null>(`${engPath(eng)}/frags/brief`)
    ledgerText.value = r?.text ?? ''
    ledgerError.value = null
  } catch (e) {
    ledgerError.value = e instanceof Error ? e.message : String(e)
  }
}
function toggled(e: Event) {
  ledgerOpen.value = (e.currentTarget as HTMLDetailsElement).open
  if (ledgerOpen.value) void readLedger()
}
watch(
  () => signals.write,
  () => {
    if (ledgerOpen.value) void readLedger()
  },
)
</script>

<template>
  <div class="space-y-6">
    <section class="rounded-lg border border-border bg-card p-4">
      <h2 class="mb-2 text-sm font-semibold">Files</h2>
      <p class="text-sm leading-relaxed text-muted-foreground">
        engagement.yaml is validated against its kind of work, its target owner and harness.yaml on save. A changed brief.md is read at the next run
        start: its credentials, scope and rules of engagement go into engagement.yaml. Where each sentence went stands below.
      </p>
      <div class="mt-4 flex flex-wrap gap-2">
        <Button variant="outline" size="sm" @click="open('engagement')"><FileText /> Edit engagement.yaml</Button>
        <Button variant="outline" size="sm" @click="open('brief')"><FileText /> Edit brief.md</Button>
      </div>

      <details class="mt-4 rounded-md border border-border px-3 py-2" @toggle="toggled">
        <summary class="cursor-pointer text-sm text-foreground">brief (ledger view)</summary>
        <p v-if="ledgerError" class="mt-2 text-sm text-bad">{{ ledgerError }}</p>
        <pre
          v-else
          class="mt-2 max-h-96 overflow-auto rounded-md bg-muted p-3 font-mono text-xs break-words whitespace-pre-wrap"
          >{{ ledgerText ?? 'Reading…' }}</pre
        >
      </details>
    </section>

    <section v-if="editor" class="rounded-lg border border-border bg-card p-4">
      <header class="mb-3 flex items-center gap-3">
        <h2 class="font-mono text-sm font-semibold">{{ FILE[editor.which] }}</h2>
        <Button variant="ghost" size="sm" class="ml-auto" @click="close"><X /> Close</Button>
      </header>
      <div ref="box">
        <RawEditor
          :key="`${editor.which}:${rev}`"
          :model-value="editor.text"
          :label="`${FILE[editor.which]} editor`"
          :busy="busy"
          :problems="problems"
          :rows="22"
          @save="save"
        />
      </div>
    </section>
  </div>
</template>
