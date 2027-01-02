<script setup lang="ts">
// The hosts on which something is or was held, a column a network, and how one led to the next (`lib/hostmap.ts`).
// Every text is drawn as text.
import { computed } from 'vue'
import { howWords, type Measure } from '@/lib/draw'
import { gone, nameOf, OUT, placeWords, type Box, type HostsLayout, type HostsModel } from '@/lib/hostmap'

const props = defineProps<{ model: HostsModel; drawn: HostsLayout; width: number; measure: Measure; picked: string | null; way: number[] }>()
const emit = defineEmits<{ pick: [id: string | null] }>()
const wide = computed(() => Math.max(props.width, props.drawn.width))
const names = computed(() => new Map(props.model.hosts.map((h) => [h.key, nameOf(h)])))
const arrows = computed(() =>
  props.drawn.arrows
    .map((a) => {
      const nos = a.steps.map((s) => props.way.indexOf(s) + 1).filter((n) => n > 0)
      const text = nos.length ? nos.join(', ') : a.steps.length > 1 ? `×${a.steps.length}` : ''
      const title = `${a.from === OUT ? 'From outside' : names.value.get(a.from)} to ${names.value.get(a.to)}: ${a.steps.map((s) => howWords(props.model.steps[s]!)).join('; ')}`
      return { ...a, lit: nos.length > 0, text, title, textW: Math.max(16, props.measure(text, 11, 600) + 9) }
    })
    .sort((a, b) => Number(a.lit) - Number(b.lit)),
)
const on = computed(() => new Set([props.picked, ...props.way.flatMap((s) => [props.model.steps[s]!.from?.host ?? OUT, props.model.steps[s]!.to.host])]))
const state = (b: Box) => [b.host && gone(b.host) && 'lost', props.picked && (b.key === props.picked ? 'picked' : on.value.has(b.key) ? 'lit' : 'dim')]
function says(b: Box): string {
  const h = b.host!
  const held = h.footholds.map((f) => `${f.lost ? 'lost, ' : ''}${placeWords(f)}${f.accounts.length ? ` as ${f.accounts.join(', ')}` : ''}${f.claimed ? ' (only a session says so)' : ''}${f.lost ? ` (${f.lost})` : ''}`)
  return `${nameOf(h)}, ${h.key}. Held: ${held.join('; ')}.${h.open ? ` ${h.open} still open here.` : ''}`
}
const press = (b: Box) => emit('pick', b.key === props.picked ? null : b.key)
</script>

<template>
  <svg
    :class="['map', picked && 'way']"
    :width="wide" :height="drawn.height" :viewBox="`${-Math.floor((wide - drawn.width) / 2)} 0 ${wide} ${drawn.height}`"
    role="group" aria-label="The hosts on which something is held, by network, and how one led to the next"
    @click.self="emit('pick', null)"
  >
    <defs>
      <marker v-for="k in ['', '-lit']" :id="`host-tip${k}`" :key="k" viewBox="0 0 10 10" refX="9" refY="5" :markerWidth="k ? 6 : 7" :markerHeight="k ? 6 : 7" orient="auto">
        <path d="M0 0L10 5L0 10z" :class="`tip${k}`" />
      </marker>
    </defs>
    <g v-for="n in drawn.heads" :key="n.x">
      <rect class="net" :x="n.x - 8" y="6" :width="drawn.w + 16" :height="drawn.height - 12" rx="8" />
      <text class="t net-name mono" :x="n.x" y="26">{{ n.name }}</text>
      <text v-for="(l, i) in n.lines" :key="i" class="t net-says" :x="n.x" :y="41 + i * 13">{{ l }}</text>
    </g>
    <g v-for="a in arrows" :key="a.id" :class="['arrow', a.lit && 'lit', a.dashed && 'dashed']">
      <title>{{ a.title }}</title>
      <path :d="a.path" :marker-end="`url(#host-tip${a.lit ? '-lit' : ''})`" />
    </g>
    <template v-for="a in arrows" :key="`on ${a.id}`">
      <g v-if="a.text" :class="['count', a.lit && 'lit']">
        <rect :x="a.label.x - a.textW / 2" :y="a.label.y - 8" :width="a.textW" height="16" rx="8" />
        <text :x="a.label.x" :y="a.label.y + 4" text-anchor="middle">{{ a.text }}</text>
      </g>
    </template>
    <template v-for="b in drawn.boxes" :key="b.key">
      <g v-if="!b.host" :class="['out', ...state(b)]" :transform="`translate(${b.x} ${b.y})`">
        <rect class="frame" :width="b.w" :height="b.h" rx="22" />
        <text class="t name" :x="b.w / 2" y="19" text-anchor="middle">From</text>
        <text class="t name" :x="b.w / 2" y="34" text-anchor="middle">outside</text>
      </g>
      <g
        v-else :data-pick="b.key" :class="['pick', ...state(b)]" :transform="`translate(${b.x} ${b.y})`"
        role="button" tabindex="0" :aria-pressed="b.key === picked" :aria-label="says(b)"
        @click="press(b)" @keydown.enter.prevent="press(b)" @keydown.space.prevent="press(b)"
      >
        <rect class="frame" :width="b.w" :height="b.h" rx="6" />
        <path class="rule" :d="`M0 ${b.rule}H${b.w}`" />
        <rect v-if="b.bar" class="bar" x="0" :y="b.bar.y" width="3" :height="b.bar.h" rx="1" />
        <circle v-for="(k, i) in b.marks" :key="i" class="mark" :cx="k.x" :cy="k.y" r="2.75" />
        <template v-if="b.chip">
          <rect class="chip" :x="b.chip.x" :y="b.chip.y" :width="b.chip.w" height="17" rx="4" />
          <text class="t chip-text" :x="b.chip.x + b.chip.w / 2" :y="b.chip.y + 12.5" text-anchor="middle">{{ b.chip.text }}</text>
        </template>
        <text v-for="(t, i) in b.texts" :key="`t${i}`" :class="t.cls" :x="t.x" :y="t.y">{{ t.text }}</text>
      </g>
    </template>
  </svg>
</template>
