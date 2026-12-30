<script setup lang="ts">
// A file under the pod's /workspace, of which the server sends the first or the last lines. While the pod does not run,
// the pane offers the registry's Pod up.
import { computed, ref, watch } from 'vue'
import { useRoute, type RouteLocationRaw } from 'vue-router'
import { Button } from '@/components/ui/button'
import { Command, Pane, Segments } from '@/components/ui/list'
import { act } from '@/lib/act'
import { defaultTail, jobFiles, jobOf, type FileModel } from '@/lib/activity'
import { engPath, get } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import { useResource } from '@/lib/live'

const props = defineProps<{ path: string; back: RouteLocationRaw }>()
const { eng } = useEngagement()
const route = useRoute()

/** The files of the job that `path` belongs to. */
const files = computed(() => {
  const job = jobOf(props.path)
  if (!job) return []
  const of = jobFiles(job)
  return [
    { key: of.out, label: 'Output' },
    { key: of.err, label: 'Errors' },
    { key: of.sh, label: 'Command' },
  ].map((f) => ({ ...f, to: { query: { ...route.query, id: f.key } } }))
})
// a job's command opens at its start, any other file at its end
const tail = ref(defaultTail(props.path))
const PARTS = [
  { label: 'Start', tail: false },
  { label: 'End', tail: true },
]

const file = useResource(() => get<FileModel>(`${engPath(eng)}/file`, { path: props.path, tail: tail.value ? 1 : 0 }))
watch(
  tail,
  () => void file.reload(),
)

// Null until the part asked for arrives, so that the pane never shows the other part's text under its name.
const shown = computed(() => {
  const m = file.data.value
  return m && m.tail === tail.value ? m : null
})
const lines = computed(() => {
  const text = shown.value?.text
  if (text === null || text === undefined) return []
  const out = text.split('\n')
  if (out[out.length - 1] === '') out.pop()
  return out
})
const extent = computed(() => {
  const m = shown.value
  if (!m) return ''
  if (m.error) return 'unreadable'
  if (m.total === null) return ''
  if (m.total === 0) return 'empty file'
  const first = m.first ?? 1
  const last = m.last ?? first
  const where = m.tail ? (first > 1 ? ' (end of the file)' : '') : last < m.total ? ' (start of the file)' : ''
  return `lines ${first}–${last} of ${m.total}${where}`
})
const podUp = computed(() => (shown.value?.pod_down ? shown.value.a['pod-up'] : undefined))

async function startPod() {
  await act(eng, 'pod-up', {}, { a: podUp.value })
  await file.reload()
}
</script>

<template>
  <Pane :title="path" :back="back" list="Jobs & files">
    <template #meta><span>{{ extent }}</span></template>
    <section class="flex flex-wrap items-center gap-2">
      <Segments v-if="files.length" :subs="files" :current="path" says="Files of the job" />
      <div class="flex gap-1.5" role="group" aria-label="Which part of the file">
        <Button v-for="p in PARTS" :key="p.label" type="button" size="sm" :variant="tail === p.tail ? 'secondary' : 'outline'" :aria-pressed="tail === p.tail" @click="tail = p.tail">{{ p.label }}</Button>
      </div>
      <Button type="button" variant="outline" size="sm" class="ml-auto" @click="file.reload()">Read again</Button>
    </section>
    <section v-if="file.error.value" class="text-sm text-bad">{{ file.error.value }}</section>
    <section v-else-if="!shown" class="text-sm text-muted-foreground">Reading the file…</section>
    <section v-else-if="shown.error" class="space-y-2 text-sm">
      <p class="wrap-anywhere text-warn">{{ shown.error }}</p>
      <Command v-if="podUp" label="Pod up" :disabled="!podUp.available" :says="podUp.available ? 'Starts the pod, to read it.' : podUp.reason" @press="startPod" />
    </section>
    <section v-else>
      <div
        tabindex="0"
        role="region"
        aria-label="The file's lines"
        class="max-h-[calc(100vh-var(--frame)-15rem)] min-h-40 overflow-auto font-mono text-xs leading-relaxed focus-visible:outline-2 focus-visible:outline-ring"
      >
        <div v-for="(ln, i) in lines" :key="i" class="grid grid-cols-[3.5rem_max-content]">
          <span class="sticky left-0 bg-card pr-3 text-right text-muted-foreground select-none">{{ (shown.first ?? 1) + i }}</span>
          <span class="pr-3 whitespace-pre">{{ ln }}</span>
        </div>
      </div>
    </section>
  </Pane>
</template>
