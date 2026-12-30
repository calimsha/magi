<script setup lang="ts">
// Activity › Live: the log as it is written, of all workers or of one, beside the coordinator and the sessions. The log
// has a stream of its own.
import { computed, watch } from 'vue'
import CoordinatorPanel from '@/components/activity/CoordinatorPanel.vue'
import LogStream from '@/components/activity/LogStream.vue'
import SessionList from '@/components/activity/SessionList.vue'
import { metricsLine, tokenLines, type CoordinatorModel, type SessionsModel } from '@/lib/activity'
import { engPath, get } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import { useResource } from '@/lib/live'
import { useQueryFilter } from '@/lib/queryFilter'

const { eng, signals } = useEngagement()
const filter = useQueryFilter(['worker'])

const worker = computed(() => filter.value('worker') ?? '')
const setWorker = (w: string) => filter.set({ worker: w || undefined })

const run = useResource(() => get<CoordinatorModel>(`${engPath(eng)}/coordinator`))
const sessions = useResource(() => get<SessionsModel>(`${engPath(eng)}/frags/sessions`))
watch(
  () => [signals.write, signals.run, signals.tick],
  () => void run.reload(),
)
watch(
  () => signals.tick,
  () => void sessions.reload(),
)

const alive = computed(() => !!run.data.value?.co.alive)
const live = computed(() => (alive.value ? (run.data.value?.co.workers ?? []) : []))
</script>

<template>
  <slot name="segments" />
  <div class="grid items-start gap-5 lg:grid-cols-[minmax(0,1fr)_360px]">
    <LogStream :worker="worker" :live="live" :running="alive" @update:worker="setWorker" />
    <aside class="min-w-0 space-y-5">
      <CoordinatorPanel :co="run.data.value?.co ?? null" :out="run.data.value?.out_tail ?? null" :error="run.error.value" />
      <section>
        <h2 class="mb-2 text-sm font-semibold">Sessions</h2>
        <p v-if="sessions.error.value" class="mb-2 text-sm text-bad">{{ sessions.error.value }}</p>
        <details v-if="sessions.data.value" class="mb-3 text-[13px] text-muted-foreground">
          <summary class="cursor-pointer hover:text-foreground">{{ metricsLine(sessions.data.value.metrics) }}</summary>
          <dl class="mt-2 grid grid-cols-[minmax(0,1fr)_auto] gap-x-6 gap-y-1">
            <template v-for="l in tokenLines(sessions.data.value.metrics)" :key="l.label">
              <dt>{{ l.label }}</dt>
              <dd class="text-right font-mono text-foreground">{{ l.value }}</dd>
            </template>
          </dl>
        </details>
        <SessionList :rows="sessions.data.value?.rows ?? []" />
      </section>
    </aside>
  </div>
</template>
