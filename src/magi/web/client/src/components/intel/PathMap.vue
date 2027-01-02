<script setup lang="ts">
// The ways of a run to its ends, from left to right (`lib/path.ts`). Every text is drawn as text.
import { computed } from 'vue'
import StepMark from '@/components/intel/StepMark.vue'
import { gainWords, type Measure } from '@/lib/draw'
import { lights, kindWords, numberOn, OUT, OUT_W, placeOf, R, severalPlaces, type Node, type PathLayout, type PathModel, type Through } from '@/lib/path'

const props = defineProps<{ model: PathModel; drawn: PathLayout; width: number; measure: Measure; picked: string | null; way: Through | null }>()
const emit = defineEmits<{ pick: [id: string | null]; unfold: [first: string] }>()

const wide = computed(() => Math.max(props.width, props.drawn.width))
const lit = (id: Node | typeof OUT) => {
  const t = props.way
  if (!t) return false
  if (id === OUT) return arrows.value.some((a) => a.lit && a.from === OUT)
  return id.goal ? arrows.value.some((a) => a.lit && a.to === id) || id.id === props.picked : id.steps.some((s) => t.no.has(s)) || arrows.value.some((a) => a.lit && a.to === id)
}
const arrows = computed(() =>
  props.drawn.arrows
    .map((a) => {
      const on = !!props.way && !!props.picked && lights(props.way, props.picked, a)
      const no = on && props.way ? numberOn(props.way, a) : ''
      return { ...a, lit: on, no, noW: Math.max(16, props.measure(no, 11, 600) + 9) }
    })
    .sort((a, b) => Number(a.lit) - Number(b.lit)),
)
const state = (it: Node) => [
  (it.goal || it.step?.end) && 'end',
  it.step?.lost && 'lost',
  props.way && (it.id === props.picked ? 'picked lit' : lit(it) ? 'lit' : 'dim'),
]
function says(it: Node): string {
  const s = it.step
  if (!s) return it.goal ? [`Goal met: ${it.goal.text}`, it.goal.note].filter(Boolean).join('. ') : `${it.count} steps folded: show them`
  return [
    `${kindWords(it)}: ${gainWords(s)}`, s.accounts.length && `as ${s.accounts.join(', ')}`, placeOf(s, severalPlaces(props.model)).join(', '),
    s.claimed && 'only a session says so', s.lost && `lost: ${s.lost}`, it.unknownAt !== null && 'start not recorded',
  ].filter(Boolean).join('. ')
}
const opens = (it: Node) => it.kind !== 'fold' || it.steps.length > 0
const press = (it: Node) => (it.kind === 'fold' ? it.steps.length && emit('unfold', it.steps[0]!) : emit('pick', it.id === props.picked ? null : it.id))
</script>

<template>
  <svg
    :class="['map', way && 'way']"
    :width="wide" :height="drawn.height" :viewBox="`${-Math.floor((wide - drawn.width) / 2)} 0 ${wide} ${drawn.height}`"
    role="group" aria-label="The steps from left to right, and the ends they led to"
    @click.self="emit('pick', null)"
  >
    <defs>
      <marker v-for="k in ['', '-lit']" :id="`path-tip${k}`" :key="k" viewBox="0 0 10 10" refX="9" refY="5" :markerWidth="k ? 6 : 7" :markerHeight="k ? 6 : 7" orient="auto">
        <path d="M0 0L10 5L0 10z" :class="`tip${k}`" />
      </marker>
    </defs>
    <g v-for="a in arrows" :key="a.id" :class="['arrow', a.lit && 'lit', a.dashed && 'dashed']">
      <title>{{ a.title }}</title>
      <path :d="a.path" :marker-end="`url(#path-tip${a.lit ? '-lit' : ''})`" />
    </g>
    <g v-for="a in arrows" :key="`on ${a.id}`">
      <text v-for="(l, i) in a.lines" :key="i" :class="['t via', way && !a.lit && 'dim']" :x="a.mid.x" :y="a.mid.y - 11 - 13 * (a.lines.length - 1 - i)" text-anchor="middle">{{ l }}</text>
      <g v-if="a.no" class="count lit">
        <rect :x="a.mid.x - a.noW / 2" :y="a.mid.y - 8" :width="a.noW" height="16" rx="8" />
        <text :x="a.mid.x" :y="a.mid.y + 4" text-anchor="middle">{{ a.no }}</text>
      </g>
    </g>
    <g v-if="drawn.out" :class="['out', way && (lit(OUT) ? 'lit' : 'dim')]" :transform="`translate(${drawn.out.x} ${drawn.out.y - 22})`">
      <rect class="frame" :width="OUT_W" height="44" rx="22" />
      <text class="t name" :x="OUT_W / 2" y="19" text-anchor="middle">From</text>
      <text class="t name" :x="OUT_W / 2" y="34" text-anchor="middle">outside</text>
    </g>
    <template v-for="it in drawn.nodes" :key="it.id">
      <text v-if="it.unknownAt !== null && !it.goal?.note" :class="['t none', way && !lit(it) && 'dim']" :x="it.unknownAt" :y="it.y + 4" text-anchor="middle">start not recorded</text>
      <g
        :data-pick="it.id" :class="[opens(it) && 'pick', ...state(it)]" :transform="`translate(${it.x.toFixed(1)} ${it.y})`"
        :role="opens(it) ? 'button' : undefined" :tabindex="opens(it) ? 0 : undefined" :aria-pressed="it.kind === 'fold' ? undefined : it.id === picked" :aria-label="says(it)"
        @click="press(it)" @keydown.enter.prevent="press(it)" @keydown.space.prevent="press(it)"
      >
        <rect class="hit" :x="-R - 3" :y="-R - 3" :width="2 * R + 6" :height="2 * R + 8" />
        <rect class="frame" :x="-drawn.w / 2" :y="R + 5" :width="drawn.w" :height="it.card.h" rx="6" />
        <StepMark :kind="it.kind" />
        <circle v-if="it.card.ring" class="mark" :cx="it.card.ring.x - drawn.w / 2" :cy="R + 5 + it.card.ring.y" r="2.75" />
        <text v-for="(t, i) in it.card.texts" :key="i" :class="t.cls" :x="t.x - drawn.w / 2" :y="R + 5 + t.y">{{ t.text }}</text>
      </g>
    </template>
  </svg>
</template>
