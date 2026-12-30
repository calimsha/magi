<script setup lang="ts">
// The run's coordinator as the heartbeat reports it, and the tail of the stdout of a run started here.
import { computed } from 'vue'
import { RouterLink } from 'vue-router'
import { Chip, Fact, Facts } from '@/components/ui/list'
import type { Coordinator } from '@/lib/activity'
import { useEngagement } from '@/lib/engagement'
import { startWords } from '@/lib/plan'

const props = defineProps<{ co: Coordinator | null; out: string | null; error?: string | null }>()
const { eng } = useEngagement()

const tone = computed(() => {
  const c = props.co
  if (!c) return 'muted'
  if (c.status === 'starting' || c.status === 'running') return 'ok'
  return c.alive || c.status === 'paused' || c.status === 'stale (no heartbeat)' ? 'warn' : 'muted'
})
const inflight = computed(() => Object.entries(props.co?.inflight ?? {}))
const starts = computed(() => Object.entries(props.co?.starts ?? {}))
</script>

<template>
  <section class="rounded-lg border border-border bg-card p-4">
    <h2 class="mb-2 text-sm font-semibold">Coordinator</h2>
    <p v-if="error" class="text-sm text-bad">{{ error }}</p>
    <Facts v-if="co">
      <Fact label="Status"><div>
        <Chip :tone="tone">{{ co.status }}</Chip>
        <span v-if="co.managed" class="ml-1.5 text-xs text-muted-foreground">
          started here, pid {{ co.managed.pid ?? '-' }}<template v-if="co.managed.exit_code !== null">, exited {{ co.managed.exit_code }}</template>
        </span>
      </div></Fact>

      <Fact label="Pid · host"><div class="font-mono text-[13px] break-all">{{ co.pid ?? '-' }} · {{ co.host ?? '-' }}</div></Fact>

      <Fact label="Started · last tick"><div class="font-mono text-[13px] break-all">
        {{ co.started_ts ?? '-' }} · {{ co.last_tick_ts ?? '-' }}<template v-if="co.age_s !== null && co.age_s !== undefined"> ({{ co.age_s }} s ago)</template>
      </div></Fact>

      <Fact label="Workers"><div class="flex flex-wrap items-center gap-1.5">
        <code v-for="w in co.workers ?? []" :key="w" class="rounded-sm bg-muted px-1.5 py-0.5 font-mono text-xs">{{ w }}</code>
        <span v-if="!co.workers?.length" class="text-muted-foreground">-</span>
        <RouterLink v-if="co.alive && co.workers?.length" :to="`/e/${eng.type}/${eng.slug}`" class="text-xs text-primary hover:underline"
          >act on them in the overview</RouterLink
        >
      </div></Fact>

      <Fact label="In flight"><div class="flex flex-wrap items-center gap-1.5">
        <Chip
          v-for="[binding, n] in inflight"
          :key="binding"
          tone="muted"
          title="sessions on this binding"
          >{{ binding }} ×{{ n }}</Chip
        >
        <span v-if="!inflight.length" class="text-muted-foreground">-</span>
      </div></Fact>

      <Fact label="Sessions this run"><div>
        {{ co.spawns_this_run ?? '-' }}<template v-if="typeof co.max_spawns === 'number'"> / {{ co.max_spawns }}</template> fresh · {{ co.resumes_this_run ?? '-' }} resumed ·
        planner {{ co.planner ?? '-' }}<template v-if="co.cooled?.length"> · cooling: {{ co.cooled.join(', ') }}</template>
      </div></Fact>

      <Fact v-if="co.awaiting?.length" label="Awaiting the planner"><div class="flex flex-wrap gap-1.5" title="Rows whose next stage starts once the planner has read their last hand-back">
          <code v-for="si in co.awaiting" :key="si" class="rounded-sm bg-muted px-1.5 py-0.5 font-mono text-xs">{{ si }}</code>
        </div></Fact>

      <Fact v-if="starts.length" label="Running starts"><div class="space-y-0.5">
          <div v-for="[si, s] in starts" :key="si" class="text-[13px]">
            <code class="font-mono text-xs">{{ si }}</code> <span class="text-muted-foreground">{{ startWords(s) }}</span>
          </div>
        </div></Fact>

      <Fact v-if="co.runners_down?.length" label="Runners down"><div class="flex flex-wrap gap-1.5">
          <Chip v-for="r in co.runners_down" :key="r.runner" tone="warn" :title="r.error ?? ''"
            >{{ r.runner }} since {{ r.since }} ({{ r.down_s }} s; {{ r.bindings.join(', ') }})</Chip
          >
        </div></Fact>
    </Facts>

    <details class="mt-4 text-sm">
      <summary class="cursor-pointer text-muted-foreground hover:text-foreground">coordinator.out (stdout tail)</summary>
      <pre class="mt-2 max-h-72 overflow-auto rounded-md bg-background/60 p-2 font-mono text-xs break-words whitespace-pre-wrap">{{ out || '(no stdout captured yet)' }}</pre>
    </details>
    <p class="mt-3 text-xs text-muted-foreground">Runs started with <code class="text-code">magi run</code> elsewhere show up through the heartbeat; stop them where they run.</p>
  </section>
</template>
