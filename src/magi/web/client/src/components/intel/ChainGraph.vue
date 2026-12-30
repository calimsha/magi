<script setup lang="ts">
// The attack path as the server laid it out (`web/chain_graph.py`), drawn as SVG. A press on a node lights the paths
// into it and out of it. Every label is text that a worker wrote and is drawn as text, never as markup.
import { Maximize, Minus, Plus, RotateCcw } from '@lucide/vue'
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { RouterLink, type RouteLocationRaw } from 'vue-router'
import ChainPicker from '@/components/intel/ChainPicker.vue'
import ChainStatusChips from '@/components/intel/ChainStatusChips.vue'
import { CHAIN_SEVERITIES, type Chain, type ChainEdge, type ChainNode } from '@/lib/activity'
import { Button } from '@/components/ui/button'
import { FIELD } from '@/components/ui/list'
import { FOCUS_ABOVE, moreNodes, spelled, useChainUi } from '@/lib/chain'
import { findingPath, SEV_CHIP } from '@/lib/findings'
import { hostPath } from '@/lib/hosts'
import { useEngagement } from '@/lib/engagement'
import { cn } from '@/lib/utils'
import { word } from '@/lib/words'

/** `chain`: what is drawn, never more nodes than the server's cap. `all`: the read of the whole chain. */
const props = defineProps<{ chain: Chain; all: Chain; expanded?: boolean; loading?: boolean }>()
const ui = useChainUi()
const { eng } = useEngagement()
const big = computed(() => props.all.nodes_total > FOCUS_ABOVE)

/** What the cap left out, by kind of node: "51 hosts, 3 findings". */
const capped = computed(() =>
  Object.entries(props.chain.scope.hidden.kinds)
    .map(([k, n]) => `${n} ${word('chain-nodes', k)}`)
    .join(', '),
)

// by the class the server gives a finding's node
const SEV: Record<string, string> = {
  'cg-sev-critical': 'fill-sev-critical/15 stroke-sev-critical',
  'cg-sev-high': 'fill-sev-high/15 stroke-sev-high',
  'cg-sev-medium': 'fill-sev-medium/15 stroke-sev-medium',
  'cg-sev-low': 'fill-sev-low/15 stroke-sev-low',
  'cg-sev-info': 'fill-sev-info/15 stroke-sev-info',
}
const PIP: Record<string, string> = {
  critical: 'fill-sev-critical',
  high: 'fill-sev-high',
  medium: 'fill-sev-medium',
  low: 'fill-sev-low',
  info: 'fill-sev-info',
}

function nodeClass(n: ChainNode): string {
  if (n.kind === 'finding') return SEV[n.cls] ?? 'fill-card stroke-border'
  if (n.kind === 'entry') return 'fill-card stroke-primary'
  if (n.kind === 'cred') return 'fill-card stroke-code [stroke-dasharray:4_2]'
  return 'fill-muted stroke-border'
}

type Status = 'confirmed' | 'hypothesis' | 'failed' | 'other'
const statusOf = (e: ChainEdge): Status =>
  e.cls === 'cg-failed' ? 'failed' : e.cls === 'cg-confirmed' ? 'confirmed' : e.dashed ? 'hypothesis' : 'other'
const edgeClass = (e: ChainEdge) =>
  e.cls === 'cg-failed' ? 'stroke-bad' : e.cls === 'cg-confirmed' ? 'stroke-ok [stroke-width:2]' : 'stroke-muted-foreground/60'
const arrowOf = (e: ChainEdge) => (e.cls === 'cg-failed' ? 'cg-arrow-bad' : e.cls === 'cg-confirmed' ? 'cg-arrow-ok' : 'cg-arrow')
const ARROWS = [
  { id: 'cg-arrow', cls: 'fill-muted-foreground/60' },
  { id: 'cg-arrow-ok', cls: 'fill-ok' },
  { id: 'cg-arrow-bad', cls: 'fill-bad' },
]

// ---- the edge-status filter and the lit path
const statusCount = computed(() => {
  const c: Record<string, number> = { confirmed: 0, hypothesis: 0, failed: 0 }
  for (const e of props.chain.edges) {
    const s = statusOf(e)
    if (s !== 'other') c[s]++
  }
  return c
})

const edges = computed(() => props.chain.edges.filter((e) => statusOf(e) === 'other' || ui.status[statusOf(e) as 'confirmed']))
/** The nodes whose every link a filter hid: they leave the drawing with their links. */
const hidden = computed(() => {
  const all = new Set<string>()
  const seen = new Set<string>()
  for (const e of props.chain.edges) {
    all.add(e.from)
    all.add(e.to)
  }
  for (const e of edges.value) {
    seen.add(e.from)
    seen.add(e.to)
  }
  return new Set([...all].filter((id) => !seen.has(id)))
})
const nodes = computed(() => props.chain.nodes.filter((n) => !hidden.value.has(n.id)))

const picked = ref<string | null>(null)
const pickedNode = computed(() => nodes.value.find((n) => n.id === picked.value) ?? null)

/** Every node reached from `start` along the visible links, forward or backward. */
function reach(start: string, forward: boolean): Set<string> {
  const next = new Map<string, string[]>()
  for (const e of edges.value) {
    const [a, b] = forward ? [e.from, e.to] : [e.to, e.from]
    next.set(a, [...(next.get(a) ?? []), b])
  }
  const seen = new Set([start])
  const todo = [start]
  while (todo.length) {
    for (const n of next.get(todo.pop()!) ?? []) {
      if (seen.has(n)) continue
      seen.add(n)
      todo.push(n)
    }
  }
  return seen
}
const lit = computed(() => {
  if (!picked.value || !pickedNode.value) return null
  const up = reach(picked.value, false)
  const down = reach(picked.value, true)
  return { up, down, nodes: new Set([...up, ...down]) }
})
const nodeDim = (n: ChainNode) => !!lit.value && !lit.value.nodes.has(n.id)
const edgeDim = (e: ChainEdge) =>
  !!lit.value && !((lit.value.up.has(e.from) && lit.value.up.has(e.to)) || (lit.value.down.has(e.from) && lit.value.down.has(e.to)))

watch(nodes, (ns) => {
  if (picked.value && !ns.some((n) => n.id === picked.value)) picked.value = null
})

function target(n: ChainNode): RouteLocationRaw | null {
  if (n.kind === 'finding') return findingPath(eng, n.id.slice('finding:'.length))
  if (n.kind === 'host') return hostPath(eng, n.id.slice('host:'.length))
  return null
}

// ---- pan and zoom
const box = ref<HTMLElement | null>(null)
const view = reactive({ k: 1, x: 0, y: 0 })
const K_MIN = 0.1
const K_MAX = 3

/** Where a graph of `size` starts in a frame of `room` at scale 1: centred when it fits, else with the graph's
 * coordinate `mid` in the middle, as far as that leaves no blank beyond the graph's edges. */
const place = (size: number, room: number, mid: number) => (size <= room ? (room - size) / 2 : Math.min(0, Math.max(room - size, room / 2 - mid)))

/** The opening view: the real size, on the focused node or at the top left. */
function frame() {
  const el = box.value
  const { width: w, height: h } = props.chain
  if (!el || !w || !h) return
  const at = props.chain.nodes.find((n) => n.id === props.chain.focus)
  view.k = 1
  view.x = place(w, el.clientWidth, at ? at.x + at.w / 2 : 0)
  view.y = place(h, el.clientHeight, at ? at.y + at.h / 2 : 0)
}
/** The whole graph in the frame, enlarged by a quarter at most. */
function fit() {
  const el = box.value
  const { width: w, height: h } = props.chain
  if (!el || !w || !h) return
  const cw = el.clientWidth
  const ch = el.clientHeight
  const k = Math.min(1.25, cw / w, ch / h)
  view.k = k
  view.x = Math.max(0, (cw - w * k) / 2)
  view.y = Math.max(0, (ch - h * k) / 2)
}
function zoom(factor: number, px?: number, py?: number) {
  const el = box.value
  if (!el) return
  const x = px ?? el.clientWidth / 2
  const y = py ?? el.clientHeight / 2
  const k = Math.min(K_MAX, Math.max(K_MIN, view.k * factor))
  view.x = x - ((x - view.x) * k) / view.k
  view.y = y - ((y - view.y) * k) / view.k
  view.k = k
}
function wheel(ev: WheelEvent) {
  const r = box.value!.getBoundingClientRect()
  zoom(Math.exp(-ev.deltaY * 0.0015), ev.clientX - r.left, ev.clientY - r.top)
}

let drag: { x: number; y: number; vx: number; vy: number } | null = null
let dragged = false
const panning = ref(false)
function down(ev: PointerEvent) {
  if (ev.button !== 0) return
  drag = { x: ev.clientX, y: ev.clientY, vx: view.x, vy: view.y }
  dragged = false
  window.addEventListener('pointermove', move)
  window.addEventListener('pointerup', up)
}
function move(ev: PointerEvent) {
  if (!drag) return
  const dx = ev.clientX - drag.x
  const dy = ev.clientY - drag.y
  if (!dragged && Math.hypot(dx, dy) < 4) return
  dragged = true
  panning.value = true
  view.x = drag.vx + dx
  view.y = drag.vy + dy
}
function up() {
  drag = null
  panning.value = false
  window.removeEventListener('pointermove', move)
  window.removeEventListener('pointerup', up)
}
onBeforeUnmount(up)

function pick(n: ChainNode | null) {
  if (dragged) return
  picked.value = n && picked.value !== n.id ? n.id : null
}

function reset() {
  picked.value = null
  for (const k of Object.keys(ui.status)) ui.status[k as 'confirmed'] = true
  frame()
}

onMounted(() => void nextTick(frame))
// Other leaves, another focus or another cap make another graph, which is framed anew. A ledger update keeps the view.
watch(
  () => [props.chain.findings.shown.join(','), props.chain.focus, props.chain.scope.limit, props.chain.scope.min_severity],
  () => void nextTick(frame),
)

function toggleSeverity(k: string) {
  ui.severities = ui.severities.includes(k) ? ui.severities.filter((x) => x !== k) : [...ui.severities, k]
}
</script>

<template>
  <div>
    <ChainPicker v-if="big || chain.focus" :chain="chain" :focus="chain.focus" />
    <div class="mb-3 flex flex-wrap items-center gap-x-5 gap-y-2 text-xs">
      <label class="flex cursor-pointer items-center gap-2 text-sm">
        <input v-model="ui.showFindings" type="checkbox" class="size-4 accent-primary" />
        Show findings
        <span class="text-muted-foreground">· {{ chain.findings.total }}</span>
      </label>
      <div v-if="ui.showFindings" class="flex flex-wrap items-center gap-1.5">
        <button
          v-for="k in CHAIN_SEVERITIES"
          :key="k"
          type="button"
          :aria-pressed="ui.severities.includes(k)"
          :class="
            cn(
              'rounded-sm border px-2 py-0.5 text-xs font-medium transition-opacity',
              SEV_CHIP[k],
              !ui.severities.includes(k) && 'border-border bg-transparent text-muted-foreground opacity-60',
            )
          "
          @click="toggleSeverity(k)"
        >
          {{ k }} · {{ chain.findings.counts[k] ?? 0 }}
        </button>
      </div>
      <label class="flex items-center gap-2 text-sm">
        Findings from
        <select
          :value="ui.minSeverity ?? ''"
          aria-label="Lowest severity of finding drawn"
          :class="FIELD"
          @change="ui.minSeverity = ($event.target as HTMLSelectElement).value || null"
        >
          <option value="">any severity</option>
          <option v-for="k in CHAIN_SEVERITIES.slice(0, -1)" :key="k" :value="k">{{ k }} and worse</option>
        </select>
      </label>
      <ChainStatusChips :counts="statusCount" />
      <p v-if="chain.findings.off_path" class="text-muted-foreground">
        {{ chain.findings.off_path }} {{ chain.findings.off_path === 1 ? 'finding is' : 'findings are' }} on hosts the path does not touch:
        <RouterLink :to="`/e/${eng.type}/${eng.slug}/findings`" class="text-primary hover:underline">Findings</RouterLink>
      </p>
    </div>

    <p
      v-if="chain.scope.hidden.cap || chain.scope.hidden.severity"
      class="mb-3 flex flex-wrap items-center gap-x-3 gap-y-1.5 text-sm text-muted-foreground"
      data-testid="chain-scope"
    >
      <span>
        {{ chain.nodes.length }} nodes drawn<template v-if="chain.scope.hidden.severity"
          >, {{ chain.scope.hidden.severity }} left out below {{ chain.scope.min_severity }}</template
        ><template v-if="chain.scope.hidden.cap"
          >, {{ chain.scope.hidden.cap }} more beyond the cap of {{ chain.scope.limit }} ({{ capped }})</template
        >.
      </span>
      <Button v-if="chain.scope.hidden.cap && chain.scope.limit < chain.scope.limit_max" variant="outline" size="sm" @click="ui.limit = moreNodes(chain)">
        Show more
      </Button>
      <span v-else-if="chain.scope.hidden.cap">That is the most the graph draws: focus on a node, or raise the severity floor, to see the rest.</span>
    </p>

    <div :class="cn('relative overflow-hidden rounded-lg border border-border bg-card transition-opacity', loading && 'opacity-60')">
      <div class="absolute top-2 right-2 z-10 flex items-center gap-1 rounded-md border border-border bg-popover/90 p-1">
        <button type="button" title="Zoom in" class="grid size-7 place-items-center rounded hover:bg-muted" @click="zoom(1.3)">
          <Plus class="size-4" />
        </button>
        <button type="button" title="Zoom out" class="grid size-7 place-items-center rounded hover:bg-muted" @click="zoom(1 / 1.3)">
          <Minus class="size-4" />
        </button>
        <button type="button" title="Fit the whole graph" class="flex h-7 items-center gap-1 rounded px-2 text-xs hover:bg-muted" @click="fit()">
          <Maximize class="size-3.5" /> Fit
        </button>
        <button type="button" title="Clear the lit path and the link filters, and frame the graph again" class="flex h-7 items-center gap-1 rounded px-2 text-xs hover:bg-muted" @click="reset">
          <RotateCcw class="size-3.5" /> Reset
        </button>
      </div>
      <div
        v-if="pickedNode"
        class="absolute bottom-2 left-2 z-10 flex max-w-[calc(100%-1rem)] flex-wrap items-center gap-x-3 gap-y-1 rounded-md border border-border bg-popover/90 px-3 py-1.5 text-xs"
      >
        <span class="text-muted-foreground">{{ word('chain-node-picked', pickedNode.kind) }}</span>
        <span class="font-medium break-words" :title="spelled(pickedNode)">{{ pickedNode.text }}</span>
        <span class="text-muted-foreground">{{ (lit?.up.size ?? 1) - 1 }} before · {{ (lit?.down.size ?? 1) - 1 }} after</span>
        <button v-if="picked !== chain.focus" type="button" class="text-primary hover:underline" @click="ui.whole = false; ui.focus = pickedNode.id">
          Focus here
        </button>
        <RouterLink v-if="target(pickedNode)" :to="target(pickedNode)!" class="text-primary hover:underline">
          {{ pickedNode.kind === 'finding' ? 'Open finding' : 'Open the host' }}
        </RouterLink>
      </div>
      <div
        ref="box"
        :class="
          cn(
            'overflow-hidden',
            expanded ? 'h-[calc(100dvh-16.5rem)] min-h-96' : 'h-[34rem] max-h-[75vh] min-h-64 resize-y',
            panning ? 'cursor-grabbing' : 'cursor-grab',
          )
        "
        @wheel.prevent="wheel"
        @pointerdown="down"
      >
        <svg class="block size-full touch-none select-none" role="img" aria-label="Attack path">
          <defs>
            <marker
              v-for="m in ARROWS"
              :id="m.id"
              :key="m.id"
              viewBox="0 0 10 10"
              refX="9"
              refY="5"
              markerWidth="7"
              markerHeight="7"
              orient="auto-start-reverse"
            >
              <path d="M0 0L10 5L0 10z" :class="m.cls" />
            </marker>
          </defs>
          <rect width="100%" height="100%" class="fill-transparent" @click="pick(null)" />
          <g :transform="`translate(${view.x} ${view.y}) scale(${view.k})`">
            <g v-for="(e, i) in edges" :key="`edge-${i}`" :class="cn('transition-opacity', edgeDim(e) && 'opacity-15')">
              <path
                :d="e.path"
                :class="cn('fill-none [stroke-width:1.5]', edgeClass(e), e.dashed && '[stroke-dasharray:5_4]')"
                :marker-end="`url(#${arrowOf(e)})`"
              />
              <text
                v-if="e.label && e.lx !== undefined && e.ly !== undefined"
                :x="e.lx"
                :y="e.ly"
                text-anchor="middle"
                class="fill-foreground stroke-card font-mono text-[11px] [paint-order:stroke] [stroke-linejoin:round] [stroke-width:4]"
              >
                {{ e.label }}
              </text>
            </g>
            <g
              v-for="n in nodes"
              :key="n.id"
              role="button"
              tabindex="0"
              :aria-pressed="picked === n.id"
              :class="cn('cursor-pointer outline-none transition-opacity focus-visible:[&>rect]:stroke-ring', nodeDim(n) && 'opacity-25')"
              @click.stop="pick(n)"
              @keydown.enter.prevent="pick(n)"
              @keydown.space.prevent="pick(n)"
            >
              <title>{{ n.sub ? `${spelled(n)} — ${n.sub}` : spelled(n) }}</title>
              <rect
                :x="n.x"
                :y="n.y"
                :width="n.w"
                :height="n.h"
                :rx="n.rx"
                :class="cn('[stroke-width:1]', nodeClass(n), picked === n.id && 'stroke-primary [stroke-width:2.5]')"
              />
              <text :x="n.tx" :y="n.ty" class="fill-foreground text-[13px] font-semibold">{{ n.label }}</text>
              <text v-if="n.label2" :x="n.tx" :y="n.ty2" class="fill-foreground text-[13px] font-semibold">{{ n.label2 }}</text>
              <text v-if="n.sub" :x="n.tx" :y="n.ty2" class="fill-muted-foreground font-mono text-[11px]">{{ n.sub }}</text>
              <template v-if="n.badge && n.by !== undefined">
                <line :x1="n.x" :x2="n.x + n.w" :y1="n.y + 46" :y2="n.y + 46" class="stroke-border" />
                <text :x="n.tx" :y="n.by" class="fill-muted-foreground font-mono text-[11px]">{{ n.badge.text }}</text>
                <template v-for="p in n.badge.sev" :key="p.k">
                  <circle :cx="n.tx + p.dx + 4" :cy="n.by - 4" r="4" :class="PIP[p.k]" />
                  <text :x="n.tx + p.dx + 11" :y="n.by" class="fill-muted-foreground font-mono text-[11px]">{{ p.n }}</text>
                </template>
              </template>
            </g>
          </g>
        </svg>
      </div>
    </div>

    <ul class="mt-3 flex flex-wrap gap-x-5 gap-y-1.5 text-xs text-muted-foreground">
      <li class="flex items-center gap-1.5">
        <svg viewBox="0 0 14 14" class="size-3.5"><rect x="1" y="1" width="12" height="12" rx="6" class="fill-card stroke-primary" /></svg>
        entry
      </li>
      <li class="flex items-center gap-1.5">
        <svg viewBox="0 0 14 14" class="size-3.5"><rect x="1" y="1" width="12" height="12" rx="2" class="fill-muted stroke-border" /></svg>
        host
      </li>
      <li class="flex items-center gap-1.5">
        <svg viewBox="0 0 14 14" class="size-3.5">
          <rect x="1" y="1" width="12" height="12" rx="6" class="fill-card stroke-code [stroke-dasharray:4_2]" />
        </svg>
        credential (reference)
      </li>
      <li v-for="k in CHAIN_SEVERITIES" :key="k" class="flex items-center gap-1.5">
        <svg viewBox="0 0 14 14" class="size-3.5"><rect x="1" y="1" width="12" height="12" rx="2" :class="SEV[`cg-sev-${k}`]" /></svg>
        {{ k === 'critical' ? 'finding critical' : k }}
      </li>
      <li class="flex items-center gap-1.5">
        <svg viewBox="0 0 14 14" class="size-3.5"><path d="M1 7H13" class="fill-none stroke-ok [stroke-width:2]" /></svg>
        link confirmed
      </li>
      <li class="flex items-center gap-1.5">
        <svg viewBox="0 0 14 14" class="size-3.5">
          <path d="M1 7H13" class="fill-none stroke-muted-foreground/60 [stroke-dasharray:3_2] [stroke-width:2]" />
        </svg>
        hypothesis
      </li>
      <li class="flex items-center gap-1.5">
        <svg viewBox="0 0 14 14" class="size-3.5"><path d="M1 7H13" class="fill-none stroke-bad [stroke-width:2]" /></svg>
        ✗ failed
      </li>
    </ul>
  </div>
</template>
