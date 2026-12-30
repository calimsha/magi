<script setup lang="ts">
// The runners, with the version of every component and what each one's state allows. While work is live, an update, a
// restart or a stop needs a reason.
import { Terminal } from '@lucide/vue'
import { computed, ref } from 'vue'
import { RouterLink } from 'vue-router'
import HostAction from '@/components/system/HostAction.vue'
import { buttonVariants } from '@/components/ui/button'
import { Chip } from '@/components/ui/list'
import { say } from '@/lib/act'
import type { CommandResult } from '@/lib/api'
import { capital } from '@/lib/format'
import { runnerConformTone, statusTone, useSystem, type RunnerRow } from '@/lib/system'

const sys = useSystem()
const m = computed(() => sys.runners.data.value)
const outdated = computed(() => m.value?.outdated ?? [])

/** What runner `r`'s state allows. */
const verbs = (r: RunnerRow) => [
  { slug: 'runtime-restart', word: 'Restart' },
  ...(r.status === 'running' ? [{ slug: 'runtime-stop', word: 'Stop' }] : []),
  ...(r.status === 'exited' || r.status === 'created' ? [{ slug: 'runtime-start', word: 'Start' }] : []),
]

/** The output of the last update: its answer's lines after the first, which the toast says. */
const output = ref('')
function updated(r: CommandResult) {
  const [first = '', ...rest] = r.message.split('\n')
  say(first, !!r.incomplete)
  output.value = rest.join('\n')
  void sys.refresh()
}
</script>

<template>
  <section id="runners">
    <div class="mb-3 flex flex-wrap items-center gap-x-3 gap-y-2">
      <h2 class="text-sm font-semibold">Runners</h2>
      <span class="text-xs text-faint">CLI updates apply in place, with no restart</span>
      <div class="ml-auto flex items-center gap-2">
        <HostAction
          v-if="outdated.length"
          :a="sys.a.value"
          slug="runtime-update"
          :given="{ all: 'yes', target: '', version: '' }"
          :guard="m?.guard"
          @done="updated"
          >Update {{ outdated.length }} outdated</HostAction
        >
        <span v-else-if="m" class="text-xs text-muted-foreground">
          {{ m.error ? 'Versions unknown' : 'Every running component is current' }}
        </span>
      </div>
    </div>

    <p v-if="m?.error" class="mb-3 rounded-md border border-bad/45 px-3 py-2 text-sm text-bad">
      Docker is unavailable: {{ m.error }}
    </p>

    <div v-if="m" class="divide-y divide-border rounded-lg border border-border bg-card">
      <article v-for="r in m.runners" :key="r.runner" class="px-4 py-3.5">
        <div class="flex flex-wrap items-center gap-x-3 gap-y-1.5">
          <span class="text-base font-semibold">{{ r.runner }}</span>
          <code class="font-mono text-xs text-faint">{{ r.container }}</code>
          <Chip :tone="statusTone(r.status)">{{ r.status }}</Chip>
          <span v-if="r.auth" class="text-xs text-muted-foreground">auth: {{ r.auth }}</span>
          <Chip v-if="r.conform" :tone="runnerConformTone(r.conform)">conform {{ r.conform }}</Chip>
          <div v-if="r.status !== 'unknown'" class="ml-auto flex items-center gap-1.5">
            <RouterLink
              v-if="r.status === 'running' && r.container"
              :to="`/term/${r.container}`"
              target="_blank"
              rel="noopener"
              :title="`A shell in ${r.container}: run pi, then /login <provider>`"
              :class="buttonVariants({ variant: 'outline', size: 'sm' })"
            >
              <Terminal /> Terminal
            </RouterLink>
            <HostAction
              v-for="v in verbs(r)"
              :key="v.slug"
              :a="sys.a.value"
              :slug="v.slug"
              :given="{ runner: r.runner }"
              :guard="r.guard"
              :about="r.runner"
              @done="sys.refresh()"
              >{{ v.word }}</HostAction
            >
          </div>
        </div>

        <p v-if="r.conform && r.conform !== 'ok' && m.conform_help[r.conform]" class="mt-1 text-xs text-muted-foreground">
          {{ capital(m.conform_help[r.conform]!) }}.
        </p>

        <ul class="mt-2.5 grid gap-1.5">
          <li v-for="c in r.components" :key="c.key" class="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
            <span class="w-52 text-muted-foreground">{{ c.title }}</span>
            <span
              class="font-mono text-xs"
              :title="c.pinned ? `Pinned in harness.yaml: ${c.pinned}` : undefined"
              >{{ c.installed ?? '—' }}</span
            >
            <span v-if="r.status !== 'running'" class="text-xs text-faint">runner {{ r.status }}</span>
            <span v-else-if="c.missing" class="text-xs text-faint" :title="c.missing">not installed</span>
            <template v-else-if="c.outdated">
              <span class="text-faint">→</span>
              <span class="font-mono text-xs text-primary">{{ c.latest }}</span>
              <HostAction
                :a="sys.a.value"
                slug="runtime-update"
                :given="{ all: 'no', target: c.key, version: c.latest ?? '' }"
                :guard="r.guard"
                :about="`${r.runner} ${c.title}`"
                @done="updated"
                >Update to {{ c.latest }}</HostAction
              >
            </template>
            <span v-else-if="c.outdated === false" class="text-xs text-faint">current</span>
            <span v-else class="text-xs text-faint" :title="c.error ?? undefined">
              {{ c.installed ? 'latest unknown' : 'version unknown' }}
            </span>
          </li>
        </ul>

        <p v-if="m.sessions[r.runner]" class="mt-2.5 text-xs text-warn">{{ m.sessions[r.runner] }}</p>
      </article>
      <p v-if="!m.runners.length" class="px-4 py-3 text-sm text-muted-foreground">No runner is configured.</p>
    </div>
    <p v-else-if="sys.runners.error.value" class="text-sm text-bad">{{ sys.runners.error.value }}</p>
    <p v-else class="text-sm text-muted-foreground">Reading the runners…</p>

    <details v-if="output" class="mt-3 rounded-lg border border-border bg-card" open>
      <summary class="cursor-pointer px-4 py-2 text-xs text-muted-foreground">Last update output</summary>
      <pre class="max-h-64 overflow-auto border-t border-border px-4 py-3 font-mono text-xs whitespace-pre-wrap">{{ output }}</pre>
    </details>

    <p class="mt-3 text-xs text-faint">
      Each provider the bindings name needs a credential in the runner: its API key in .env, which
      <code class="text-code">.env.example</code> lists and <code class="text-code">./start.sh</code> passes in, or a
      login: open a runner's shell, run <code class="text-code">pi</code>, then
      <code class="text-code">/login &lt;provider&gt;</code> (kept in the pi-home volume).
    </p>
  </section>
</template>
