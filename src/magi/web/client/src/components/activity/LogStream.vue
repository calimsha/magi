<script setup lang="ts">
// The last lines of coordinator.log and the records it gains, one stream, without the models' reasoning. Scrolling up
// pauses: the lines that arrive wait until the operator follows again. A new connection begins with the last lines.
import { ArrowDownToLine, Pause } from '@lucide/vue'
import { computed, nextTick, onBeforeUnmount, onMounted, ref, shallowRef, watch } from 'vue'
import { Button } from '@/components/ui/button'
import { FIELD } from '@/components/ui/list'
import { lineTone, type LogLine, type LogTail } from '@/lib/activity'
import { engPath } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import { eventSource } from '@/lib/sse'
import { cn } from '@/lib/utils'

const props = defineProps<{ worker: string; live: string[]; running: boolean }>()
const emit = defineEmits<{ 'update:worker': [worker: string] }>()
const { eng } = useEngagement()

const MAX_LINES = 3000
const MERGED_TEXT = 4000 // a merged message keeps its newest characters, as many as `MERGED_TEXT` of `web/logview.py`
const ROW_ALL = 'grid-cols-[4.5rem_9.5rem_1rem_minmax(0,1fr)]'
const ROW_ONE = 'grid-cols-[4.5rem_1rem_minmax(0,1fr)]'

type Shown = LogLine & { id: number }
const lines = shallowRef<Shown[]>([])
const known = shallowRef<string[]>([]) // the workers that the tail and the stream named
const loaded = ref(false)
const failed = ref<string | null>(null)
const follow = ref(true)
const waiting = ref(0)
const box = ref<HTMLElement | null>(null)

const picked = computed({
  get: () => props.worker,
  set: (w: string) => emit('update:worker', w),
})
const choices = computed(() => {
  const names = new Set<string>([...props.live, ...known.value])
  if (props.worker) names.add(props.worker)
  const alive = (w: string) => Number(props.live.includes(w))
  return [...names].sort((a, b) => alive(b) - alive(a) || a.localeCompare(b))
})

let seq = 0
let queue: LogLine[] = []
let held: LogLine[] = []
let timer: ReturnType<typeof setTimeout> | undefined
let retry: ReturnType<typeof setTimeout> | undefined
let source: EventSource | null = null
let lastTop = 0

/** `prev` with `recs` after it. A message fragment joins the line before it when worker and kind are the same. */
function fold(prev: Shown[], recs: LogLine[]): Shown[] {
  const out = prev.slice()
  for (const r of recs) {
    const last = out[out.length - 1]
    if (r.merge && last && last.merge === r.merge && last.who === r.who) {
      out[out.length - 1] = { ...last, body: (last.body + r.body).slice(-MERGED_TEXT) }
    } else {
      out.push({ ...r, id: ++seq })
    }
  }
  return out.length > MAX_LINES ? out.slice(-MAX_LINES) : out
}

function learn(recs: LogLine[]) {
  const fresh = recs.map((r) => r.worker).filter((w): w is string => !!w && !known.value.includes(w))
  if (fresh.length) known.value = [...known.value, ...new Set(fresh)]
}

function add(recs: LogLine[]) {
  learn(recs)
  lines.value = fold(lines.value, recs)
}

async function toEnd() {
  await nextTick()
  const el = box.value
  if (el && follow.value) {
    el.scrollTop = el.scrollHeight
    lastTop = el.scrollTop
  }
}

function drain() {
  timer = undefined
  const recs = queue
  queue = []
  add(recs)
  void toEnd()
}

function ingest(rec: LogLine) {
  if (!follow.value) {
    held.push(rec)
    if (held.length > MAX_LINES) held.shift()
    waiting.value = held.length
    return
  }
  queue.push(rec)
  timer ??= setTimeout(drain, 120)
}

async function resume() {
  follow.value = true
  const recs = held
  held = []
  waiting.value = 0
  if (recs.length) add(recs)
  await toEnd()
}

function onScroll() {
  const el = box.value
  if (!el) return
  const gap = el.scrollHeight - el.scrollTop - el.clientHeight
  if (follow.value && el.scrollTop < lastTop && gap >= 40) follow.value = false
  else if (!follow.value && gap < 4) void resume()
  lastTop = el.scrollTop
}

function toggle() {
  if (follow.value) follow.value = false
  else void resume()
}

function close() {
  source?.close()
  source = null
  clearTimeout(timer)
  clearTimeout(retry)
  timer = retry = undefined
  queue = []
}

/** Shows what a connection begins with, in place of all that was shown. */
function begin(tail: LogTail) {
  clearTimeout(timer)
  timer = undefined
  queue = []
  held = []
  waiting.value = 0
  lines.value = tail.lines.map((r) => ({ ...r, id: ++seq }))
  known.value = tail.workers
  failed.value = null
  loaded.value = true
  follow.value = true
  void toEnd()
}

/** Opens the log's stream, and again a while after it dropped. */
function start() {
  close()
  loaded.value = false
  const q = props.worker ? `?worker=${encodeURIComponent(props.worker)}` : ''
  const es = eventSource(`${engPath(eng)}/log/stream${q}`)
  es.addEventListener('tail', (ev) => begin(JSON.parse((ev as MessageEvent<string>).data) as LogTail))
  es.onmessage = (ev: MessageEvent<string>) => ingest(JSON.parse(ev.data) as LogLine)
  es.onerror = () => {
    close()
    failed.value = 'The log is not available now. Trying again…'
    retry = setTimeout(start, 2000)
  }
  source = es
}

onMounted(start)
watch(() => props.worker, start)
onBeforeUnmount(close)
</script>

<template>
  <section class="min-w-0 overflow-hidden rounded-lg border border-border bg-card">
    <div class="flex flex-wrap items-center gap-3 border-b border-border px-3 py-2">
      <h2 class="text-sm font-semibold">Live stream</h2>
      <select
        v-model="picked"
        aria-label="Worker"
        :class="[FIELD, 'max-w-60 font-mono']"
      >
        <option value="">all workers</option>
        <option v-for="w in choices" :key="w" :value="w">{{ live.includes(w) ? '● ' : '' }}{{ w }}</option>
      </select>
      <span v-if="running" class="flex items-center gap-1.5 text-xs text-ok">
        <span class="size-1.5 animate-pulse rounded-full bg-ok" /> running now
      </span>
      <Button
        size="sm"
        variant="outline"
        class="ml-auto gap-1.5"
        :title="follow ? 'Stop following; new lines wait' : 'Show the new lines and follow the log'"
        @click="toggle"
      >
        <template v-if="follow"><Pause class="size-3.5" /> Pause</template>
        <template v-else><ArrowDownToLine class="size-3.5" /> Follow<template v-if="waiting"> · {{ waiting }} new</template></template>
      </Button>
    </div>

    <div
      ref="box"
      tabindex="0"
      role="log"
      aria-live="off"
      aria-label="Live stream"
      class="max-h-[calc(100vh-20rem)] min-h-80 overflow-auto py-1 font-mono text-xs leading-relaxed [overflow-anchor:none] focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
      @scroll.passive="onScroll"
    >
      <p v-if="failed" class="px-4 py-3 font-sans text-sm text-bad">{{ failed }}</p>
      <p v-else-if="loaded && !lines.length" class="px-4 py-3 font-sans text-sm text-muted-foreground">
        Nothing logged yet<template v-if="worker"> by {{ worker }}</template>.
      </p>
      <p v-else-if="!loaded" class="px-4 py-3 font-sans text-sm text-muted-foreground">Reading the log…</p>
      <div v-for="l in lines" :key="l.id" :class="cn('grid items-baseline gap-x-2 px-3 py-0.5', worker ? ROW_ONE : ROW_ALL)">
        <span class="text-muted-foreground" :title="l.ts">{{ l.hm }}</span>
        <span v-if="!worker" class="truncate rounded-sm bg-muted px-1.5 text-xs text-muted-foreground" :title="l.who">{{ l.who }}</span>
        <span :class="cn('text-center', lineTone(l.cls))">{{ l.k }}</span>
        <details v-if="l.fold" :class="cn('min-w-0', lineTone(l.cls))">
          <summary class="cursor-pointer truncate">{{ l.summary }}</summary>
          <pre class="mt-1 max-h-80 overflow-auto rounded-sm bg-background/60 p-2 break-words whitespace-pre-wrap">{{ l.body }}</pre>
        </details>
        <span v-else :class="cn('min-w-0 break-words whitespace-pre-wrap', lineTone(l.cls))">{{ l.body }}</span>
      </div>
    </div>

    <p class="border-t border-border px-3 py-2 text-xs text-muted-foreground">
      Reasoning is not streamed. A worker's consecutive messages merge into one line; tool results fold (click to expand).
    </p>
  </section>
</template>
