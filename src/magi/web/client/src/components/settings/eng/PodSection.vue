<script setup lang="ts">
// The pod with its commands and its VPN. The pod's state has no version, so it is read again on every tick of the
// engagement's stream.
import { Monitor, Power, PowerOff, Terminal, Trash2 } from '@lucide/vue'
import { computed, ref, watch } from 'vue'
import { Button, buttonVariants } from '@/components/ui/button'
import { Chip, type ChipTone } from '@/components/ui/list'
import { capital } from '@/lib/format'
import { act } from '@/lib/act'
import { engPath, get } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import { useResource } from '@/lib/live'
import type { EngSettings, PodFragment } from '@/lib/settings'
import { word } from '@/lib/words'
import { whyNot } from './helpers'
import VpnCard from './VpnCard.vue'

defineProps<{ model: EngSettings }>()
const emit = defineEmits<{ changed: [] }>()
const { eng, frame, signals } = useEngagement()

const frag = useResource(() => get<PodFragment>(`${engPath(eng)}/frags/pod`))
watch(
  () => signals.tick,
  () => void frag.reload(),
)
const f = computed(() => frag.data.value)
const running = computed(() => f.value?.pod.status === 'running')
const down = computed(() => `pod ${f.value?.pod.status ?? 'unknown'}`)
const wayOut = computed(() => f.value?.pod.way_out ?? '')
/** What the state means for the operator, '' for one the page has no words for. */
const wayOutHint = computed(() => (word('way-out', wayOut.value) === wayOut.value ? '' : word('way-out', wayOut.value)))
const base = `/e/${eng.type}/${eng.slug}`

const TONE: Record<string, ChipTone> = { running: 'ok', absent: 'bad', exited: 'bad' }

const JOB: Record<'up' | 'remove', [going: string, done: string]> = { up: ['creating…', 'created'], remove: ['removing…', 'removed'] }
const job = computed(() => {
  const j = f.value?.job
  if (!j) return null
  const [going, done] = JOB[j.action]
  if (j.running) return { word: going, tone: 'warn' as const }
  return j.code === 0 ? { word: done, tone: 'ok' as const } : { word: 'failed', tone: 'bad' as const }
})

const why = (slug: string) => (f.value ? whyNot(f.value.a, slug) : '')
const label = (slug: string, fallback: string) => capital(f.value?.a[slug]?.name ?? fallback)
const reasons = computed(() =>
  (['pod-up', 'pod-down', 'pod-remove'] as const).map((slug) => ({ slug, why: why(slug) })).filter((x) => x.why),
)

const busy = ref<'pod-up' | 'pod-down' | 'pod-remove' | null>(null)
async function run(slug: 'pod-up' | 'pod-down' | 'pod-remove') {
  const x = f.value
  if (!x || busy.value) return
  busy.value = slug
  try {
    await act(eng, slug, {}, {
      a: x.a[slug],
      confirm: slug === 'pod-remove' ? `Remove ${x.pod.container ?? 'the pod'}? Its workspace goes with it.` : undefined,
    })
  } finally {
    busy.value = null
  }
  await Promise.all([frag.reload(), frame.reload()])
}
</script>

<template>
  <div class="space-y-6">
    <section id="pod-card" class="rounded-lg border border-border bg-card p-4">
      <p v-if="frag.error.value && !f" class="text-sm text-bad">{{ frag.error.value }}</p>
      <p v-else-if="!f" class="text-sm text-muted-foreground">Reading the pod…</p>
      <template v-else-if="f">
        <p v-if="frag.error.value" class="mb-3 text-xs text-warn">Could not refresh the pod: {{ frag.error.value }}</p>
        <div class="flex flex-wrap items-center gap-x-3 gap-y-2">
          <h2 class="text-sm font-semibold">Pod</h2>
          <code v-if="f.pod.container" class="font-mono text-sm">{{ f.pod.container }}</code>
          <Chip :tone="TONE[f.pod.status ?? ''] ?? 'muted'">{{ f.pod.status }}</Chip>
          <span class="text-xs text-muted-foreground"
            >{{ f.pod.network || '-' }}<template v-if="f.pod.exegol_ip"> · {{ f.pod.exegol_ip }}</template></span
          >
        </div>

        <div class="mt-3 flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" :disabled="!!why('pod-up') || !!busy" :title="f.a['pod-up']?.summary" @click="run('pod-up')">
            <Power /> {{ label('pod-up', 'Pod up') }}
          </Button>
          <Button
            variant="outline"
            size="sm"
            :disabled="!!why('pod-down') || !!busy"
            :title="f.a['pod-down']?.summary"
            @click="run('pod-down')"
          >
            <PowerOff /> {{ label('pod-down', 'Pod down') }}
          </Button>
          <Button
            variant="outline"
            size="sm"
            class="text-bad"
            :disabled="!!why('pod-remove') || !!busy"
            :title="f.a['pod-remove']?.summary"
            @click="run('pod-remove')"
          >
            <Trash2 /> Remove pod
          </Button>
          <a
            v-if="running"
            :href="`${base}/terminal`"
            target="_blank"
            rel="noopener"
            :class="buttonVariants({ variant: 'outline', size: 'sm' })"
          >
            <Terminal /> Terminal
          </a>
          <Button v-else variant="outline" size="sm" disabled :title="down"><Terminal /> Terminal</Button>
          <template v-if="f.pod.desktop_url">
            <a
              v-if="running"
              :href="`${base}/desktop`"
              target="_blank"
              rel="noopener"
              :class="buttonVariants({ variant: 'outline', size: 'sm' })"
            >
              <Monitor /> Desktop
            </a>
            <Button v-else variant="outline" size="sm" disabled :title="down"><Monitor /> Desktop</Button>
          </template>
          <span v-else-if="running" class="text-xs text-muted-foreground">
            No link to a desktop, which a pod gets when it is made with pod.desktop set.
          </span>
          <span v-if="busy" class="text-xs text-muted-foreground">working…</span>
          <span v-else-if="!running" class="text-xs text-muted-foreground">Terminal and Desktop need a running pod ({{ down }}).</span>
        </div>
        <ul v-if="reasons.length" class="mt-2 space-y-0.5 text-xs text-muted-foreground">
          <li v-for="x in reasons" :key="x.slug">{{ label(x.slug, x.slug) }}: {{ x.why }}</li>
        </ul>

        <dl class="mt-4 grid grid-cols-[6rem_minmax(0,1fr)] gap-x-3 gap-y-1.5 text-sm">
          <template v-if="f.pod.workspace">
            <dt class="text-muted-foreground">Workspace</dt>
            <dd class="font-mono text-[13px] break-all">{{ f.pod.workspace }}</dd>
          </template>
          <template v-if="f.pod.ports?.length">
            <dt class="text-muted-foreground">Ports</dt>
            <dd class="break-words">{{ f.pod.ports.join(', ') }}</dd>
          </template>
          <template v-if="wayOut">
            <dt class="text-muted-foreground">Way out</dt>
            <dd class="break-words">
              {{ wayOut }}
              <span v-if="wayOutHint" class="block text-xs text-muted-foreground">{{ wayOutHint }}</span>
            </dd>
          </template>
          <template v-if="f.pod.memory || f.pod.memory_due">
            <dt class="text-muted-foreground">Memory</dt>
            <dd class="break-words">
              {{ f.pod.memory ? `${f.pod.memory} at most` : 'no limit' }}
              <span v-if="f.pod.memory_due" class="block text-xs text-muted-foreground">From the next Pod up on: {{ f.pod.memory_due }}</span>
            </dd>
          </template>
          <template v-if="f.pod.error">
            <dt class="text-muted-foreground">Error</dt>
            <dd class="text-xs break-words text-bad">{{ f.pod.error }}</dd>
          </template>
          <template v-if="f.pod.shell">
            <dt class="text-muted-foreground">Shell</dt>
            <dd class="font-mono text-[13px] break-all">{{ f.pod.shell }}</dd>
          </template>
        </dl>

        <template v-if="f.job && job">
          <p class="mt-4 flex flex-wrap items-center gap-2 text-xs">
            <Chip :tone="job.tone">{{ job.word }}</Chip>
            <span class="text-muted-foreground">host agent job {{ f.job.id }}</span>
          </p>
          <details class="mt-2 text-xs">
            <summary class="cursor-pointer text-muted-foreground">agent output</summary>
            <pre class="mt-2 max-h-64 overflow-auto rounded-md bg-muted p-3 font-mono text-xs whitespace-pre-wrap">{{ f.job.output }}</pre>
          </details>
        </template>
        <details v-if="f.pod.status === 'absent' && !f.job?.running" class="mt-3 text-xs">
          <summary class="cursor-pointer text-muted-foreground">without the host agent: create it on the host</summary>
          <pre class="mt-2 overflow-auto rounded-md bg-muted p-3 font-mono text-xs whitespace-pre-wrap">{{ f.up_cmd }}</pre>
        </details>
      </template>
    </section>

    <VpnCard
      :rows="model.vpn"
      :a="model.a"
      :pod="f?.pod ?? null"
      :follows="f?.gateway_follows ?? false"
      :pod-a="f?.a ?? null"
      :removing="!!busy"
      @changed="emit('changed')"
      @remove="run('pod-remove')"
    />
  </div>
</template>
