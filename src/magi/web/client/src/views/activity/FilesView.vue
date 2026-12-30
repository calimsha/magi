<script setup lang="ts">
// Activity › Jobs & files: the pod's jobs and the workers' tool calls, newest first. `?id=` is the open file's path.
import { computed, watch } from 'vue'
import FilePane from '@/components/activity/FilePane.vue'
import { Lines, Split, type LineRow } from '@/components/ui/list'
import { jobFiles, jobOf, ranApart, type JobRow, type Paged, type TranscriptRow } from '@/lib/activity'
import { engPath, get } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import { clock } from '@/lib/format'
import { usePages } from '@/lib/paging'
import { useOpen } from '@/lib/queryFilter'

const { eng, signals } = useEngagement()
const { open, to, back } = useOpen()
const jobs = usePages((page) => get<Paged<JobRow>>(`${engPath(eng)}/frags/jobs`, { page }))
const calls = usePages((page) => get<Paged<TranscriptRow>>(`${engPath(eng)}/frags/transcripts`, { page }))
watch(
  () => signals.tick,
  () => {
    void jobs.reload()
    void calls.reload()
  },
)

/** The line of the open file. A job's three files share its line. */
const line = computed(() => {
  const job = open.value && jobOf(open.value)
  return job ? jobFiles(job).out : open.value
})
const DOT = { ok: 'bg-ok', warn: 'bg-warn', bad: 'bg-bad', muted: 'bg-muted-foreground' }
const ended = (code: number | null) => (code === null ? { text: 'done', tone: 'muted' as const } : { text: `exit ${code}`, tone: code ? ('bad' as const) : ('ok' as const) })

const jobLines = computed<LineRow[]>(() =>
  (jobs.data.value?.rows ?? []).map((j) => {
    const at = j.status === 'running' ? { text: 'running', tone: 'warn' as const } : ended(j.exit_code)
    return { id: jobFiles(j.job_id).out, name: j.label || j.job_id, where: '', dot: DOT[at.tone], says: at.text, chips: [at], end: j.job_id, mono: true }
  }),
)
const callLines = computed<LineRow[]>(() =>
  (calls.data.value?.rows ?? []).map((t, i) => {
    const at = ended(t.exit_code)
    return {
      id: t.path || `call-${t.ts}-${i}`,
      name: t.summary,
      where: `${t.worker_id} · ${t.tool}`,
      dot: DOT[at.tone],
      says: at.text,
      chips: [
        at,
        ...(t.path ? [] : [{ text: 'no output kept', tone: 'muted' as const }]),
        ...(ranApart(t.path) ? [{ text: 'apart', tone: 'muted' as const }] : []),
      ],
      end: clock(t.ts),
      mono: true,
    }
  }),
)
/** A call that kept no output has no file to open. */
const callTo = (id: string) => (id.startsWith('call-') ? undefined : to(id))
const H2 = 'mb-2 text-sm font-semibold'
</script>

<template>
  <Split :open="open" :line="line">
    <template #above><slot name="segments" /></template>

    <div class="space-y-5">
      <section>
        <h2 :class="H2">Jobs in the pod <span class="font-normal text-muted-foreground tabular-nums">{{ jobs.data.value?.total }}</span></h2>
        <p v-if="jobs.error.value ?? jobs.data.value?.error" class="text-sm text-bad">{{ jobs.error.value ?? jobs.data.value?.error }}</p>
        <Lines v-else-if="jobLines.length" :lines="jobLines" :to="to" :current="line" :more="jobs.left.value ? `Show more of the ${jobs.left.value} left` : undefined" @more="jobs.more" />
        <p v-else class="text-sm text-muted-foreground">{{ jobs.data.value ? 'No jobs in the pod.' : 'Reading the pod…' }}</p>
      </section>
      <section>
        <h2 :class="H2">Tool calls <span class="font-normal text-muted-foreground tabular-nums">{{ calls.data.value?.total }}</span></h2>
        <p v-if="calls.error.value" class="text-sm text-bad">{{ calls.error.value }}</p>
        <Lines v-else-if="callLines.length" :lines="callLines" :to="callTo" :current="line" :more="calls.left.value ? `Show more of the ${calls.left.value} left` : undefined" @more="calls.more" />
        <p v-else class="text-sm text-muted-foreground">{{ calls.data.value ? 'No tool call yet.' : 'Reading the calls…' }}</p>
      </section>
    </div>

    <template #pane><FilePane :key="open!" :path="open!" :back="back" /></template>
  </Split>
</template>
