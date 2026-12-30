<script setup lang="ts">
// The host agent, the Exegol wrapper that it upgrades, and the jobs it ran.
import { computed } from 'vue'
import HostAction from '@/components/system/HostAction.vue'
import { Chip } from '@/components/ui/list'
import { useSystem } from '@/lib/system'

const sys = useSystem()
const m = computed(() => sys.agent.data.value)
const jobs = computed(() => sys.jobs.data.value)
</script>

<template>
  <section id="agent">
    <h2 class="mb-2 text-sm font-semibold">Host agent</h2>
    <div class="space-y-3 rounded-lg border border-border bg-card p-4">
      <template v-if="m">
        <div class="flex flex-wrap items-center gap-2">
          <Chip v-if="m.agent.ok" tone="ok">Host agent ok</Chip>
          <Chip v-else tone="warn">Host agent unreachable</Chip>
          <span v-if="m.agent.ok && m.agent.compose" class="text-xs text-faint">{{ m.agent.compose }}</span>
        </div>
        <p v-if="!m.agent.ok" class="text-xs text-muted-foreground">
          {{ m.agent.error }}. Run <code class="text-code">uv run magi agent</code> on the host (see
          deploy/magi-agent.service).
        </p>
        <div class="flex flex-wrap items-center gap-x-2 gap-y-1.5 text-sm">
          <span>
            Exegol wrapper <b>{{ m.wrapper.installed ?? '?' }}</b>
          </span>
          <span v-if="m.wrapper.latest" class="text-xs text-faint">· latest {{ m.wrapper.latest }}</span>
          <span v-if="!m.agent.ok" class="ml-auto text-xs text-faint">host agent unreachable</span>
          <span v-else-if="m.wrapper.outdated === false" class="ml-auto text-xs text-faint">current</span>
          <HostAction v-else class="ml-auto" :a="sys.a.value" slug="wrapper-upgrade" @done="sys.refresh()" />
        </div>
      </template>
      <p v-else-if="sys.agent.error.value" class="text-sm text-bad">{{ sys.agent.error.value }}</p>
      <p v-else class="text-sm text-muted-foreground">Asking the host agent…</p>
      <p class="text-xs text-faint">
        Runs on the host (<code class="text-code">uv run magi agent</code> or the systemd unit in deploy/): creates Exegol
        pods, rebuilds and restarts this stack, upgrades the wrapper.
      </p>
    </div>

    <h3 class="mt-5 mb-2 text-sm font-semibold">Agent jobs</h3>
    <p v-if="jobs?.error" class="text-sm text-muted-foreground">{{ jobs.error }}</p>
    <p v-else-if="jobs && !jobs.jobs.length" class="text-sm text-muted-foreground">No jobs yet.</p>
    <div v-else-if="jobs" class="divide-y divide-border rounded-lg border border-border bg-card">
      <details v-for="j in jobs.jobs" :key="j.id" :open="j.running" class="px-4 py-2.5">
        <summary class="flex cursor-pointer flex-wrap items-center gap-2 text-sm">
          <Chip :tone="j.running ? 'warn' : j.code === 0 ? 'ok' : 'bad'">{{ j.running ? 'running' : j.code }}</Chip>
          <code class="min-w-0 font-mono text-xs break-all">{{ j.cmd }}</code>
        </summary>
        <pre class="mt-2 max-h-56 overflow-auto rounded-md bg-muted p-2.5 font-mono text-xs whitespace-pre-wrap">{{
          j.output
        }}</pre>
      </details>
    </div>
  </section>
</template>
