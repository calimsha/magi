<script setup lang="ts">
// The control of a typed value, drawn from its type alone (`Control`), with this same control for each of its parts.
// The parent draws the label, the help and the bounds. The value may hold parts left empty, which `clean` drops.
import { ArrowUp, Plus, X } from '@lucide/vue'
import { computed, ref } from 'vue'
import { Button } from '@/components/ui/button'
import { FIELD } from '@/components/ui/list'
import { type Candidate, type Value } from '@/lib/actions'
import type { Control, Json } from '@/lib/types'
import { choice } from '@/lib/words'
import Choices from './Choices.vue'

const props = defineProps<{ arg: Control; candidates?: Candidate[]; id?: string; optional?: boolean; standard?: Json }>()
const value = defineModel<Value>({ required: true })

type Rec = Record<string, Json>
const list = computed(() => (Array.isArray(value.value) ? value.value : []))
const rec = computed(() => (value.value && typeof value.value === 'object' && !Array.isArray(value.value) ? (value.value as Rec) : {}))
const text = computed({ get: () => String(value.value ?? ''), set: (v: string) => (value.value = v) })
const numeric = (c: Control | null) => c?.kind === 'int' || c?.kind === 'float'
const put = (n: number, v: Json) => (value.value = list.value.map((x, i) => (i === n ? v : x)))
const drop = (n: number) => (value.value = list.value.filter((_, i) => i !== n))
const part = (key: string, v: Value) => (value.value = { ...rec.value, [key]: v as Json })
const target = (e: Event) => (e.target as HTMLInputElement).value

// ---- one or some of a known few, worded by the control's name
function worded(v: string): Candidate {
  const { label, line } = choice(props.arg.name, v)
  return { value: v, label, hint: line, why: '' }
}
const items = computed<Candidate[]>(() => {
  const read = props.candidates ?? []
  const known = props.arg.choices
  return [...known.map((v) => ({ ...worded(v), why: read.find((c) => c.value === v)?.why ?? '' })), ...read.filter((c) => !known.includes(c.value))]
})
const none = computed(() => props.arg.none || 'Nothing to choose from now.')
const picks = computed(() => props.arg.kind !== 'map' && !props.arg.ordered && !props.arg.then && (props.arg.of.length > 0 || props.arg.choices.length > 0))
const picked = computed({
  get: () => (props.arg.kind === 'list' ? (list.value as string[]) : text.value),
  set: (v: string | string[]) => (value.value = v),
})
const rest = computed(() => items.value.filter((c) => !list.value.includes(c.value)))
const nameOf = (v: Json) => items.value.find((c) => c.value === v)?.label ?? String(v)
function pick(e: Event) {
  if (target(e)) value.value = [...list.value, target(e)]
  ;(e.target as HTMLSelectElement).value = ''
}
const up = (n: number) => (value.value = list.value.map((x, i, all) => (i === n - 1 ? all[n]! : i === n ? all[n - 1]! : x)))

// ---- a text of two parts
const cut = computed(() => text.value.indexOf(props.arg.then))
const first = computed(() => (cut.value < 0 ? '' : text.value.slice(0, cut.value)))
const second = computed(() => text.value.slice(cut.value < 0 ? 0 : cut.value + props.arg.then.length))
const join = (a: string, b: string) => (value.value = a || b ? `${a}${props.arg.then}${b}` : '')

// ---- lines, a mapping's keys, a time in UTC
const lines = computed({
  get: () => list.value.join('\n'),
  set: (v: string) => (value.value = v ? v.split('\n').map((x) => (numeric(props.arg.item) && x.trim() && !Number.isNaN(Number(x)) ? Number(x) : x)) : []),
})
const keys = computed(() => [...new Set([...props.arg.choices, ...Object.keys(rec.value)])])
const added = ref('')
function addKey() {
  if (added.value.trim()) part(added.value.trim(), props.arg.item?.kind === 'list' ? [] : null)
  added.value = ''
}
const time = computed({
  get: () => (text.value ? new Date(text.value).toISOString().slice(0, 16) : ''),
  set: (v: string) => (value.value = v ? `${v}:00Z` : null),
})
const AREA = 'w-full resize-y rounded-md border border-input bg-card px-2 py-1.5 text-sm focus:border-ring focus:outline-none'
</script>

<template>
  <input v-if="arg.kind === 'bool'" :id="id" type="checkbox" :checked="value === true" class="mt-1" @change="value = ($event.target as HTMLInputElement).checked" />
  <Choices v-else-if="picks" v-model="picked" :items="items" :many="arg.kind === 'list'" :free="arg.free" :optional="optional" :label="arg.label" :none="none" :worded="worded" :standard="standard" />
  <div v-else-if="arg.then" class="flex items-center gap-1.5">
    <select :id="id" :value="first" :aria-label="`${arg.label}: ${arg.of.join(' ')}`" :class="[FIELD, 'w-40']" @change="join(target($event), second)">
      <option value="" disabled>Choose…</option>
      <option v-if="first && !items.some((c) => c.value === first)" :value="first">{{ first }}</option>
      <option v-for="c in items" :key="c.value" :value="c.value">{{ c.label }}</option>
    </select>
    <span class="text-muted-foreground">{{ arg.then }}</span>
    <input :value="second" type="text" autocomplete="off" spellcheck="false" :aria-label="arg.label" :class="[FIELD, 'min-w-0 flex-1']" @input="join(first, target($event))" />
  </div>
  <div v-else-if="arg.ordered" class="space-y-1.5">
    <ol v-if="list.length" class="space-y-1">
      <li v-for="(v, n) in list" :key="String(v)" class="flex items-center gap-2 text-sm">
        <span class="w-4 text-right text-xs text-muted-foreground">{{ n + 1 }}</span>
        <span class="min-w-0 flex-1 truncate">{{ nameOf(v) }}</span>
        <Button v-if="n" type="button" variant="ghost" size="icon-xs" :aria-label="`Move ${nameOf(v)} up`" title="Move up" @click="up(n)"><ArrowUp /></Button>
        <Button type="button" variant="ghost" size="icon-xs" :aria-label="`Remove ${nameOf(v)}`" title="Remove" @click="drop(n)"><X /></Button>
      </li>
    </ol>
    <select v-if="rest.length" :id="id" :aria-label="`Add to ${arg.label}`" :class="[FIELD, 'w-full text-muted-foreground']" @change="pick">
      <option value="">{{ list.length ? 'Add one behind…' : 'None: add one…' }}</option>
      <option v-for="c in rest" :key="c.value" :value="c.value">{{ c.label }}{{ c.hint && ` (${c.hint})` }}</option>
    </select>
    <p v-else-if="!list.length" class="text-[13px] text-muted-foreground">{{ none }}</p>
  </div>
  <div v-else-if="arg.kind === 'list' && arg.item?.kind === 'record'" class="space-y-1.5">
    <div v-for="(r, n) in list" :key="n" class="flex flex-wrap items-center gap-1.5">
      <label v-for="f in arg.item.fields" :key="f.name" :class="['flex items-center gap-1.5 text-xs text-muted-foreground', f.kind !== 'time' && 'min-w-0 flex-1']">
        {{ f.label }}
        <TypedControl :model-value="(r as Rec)[f.name] ?? null" :arg="f" @update:model-value="put(n, { ...(r as Rec), [f.name]: $event as Json })" />
      </label>
      <Button type="button" variant="ghost" size="sm" @click="drop(n)"><X /> Remove</Button>
    </div>
    <Button type="button" variant="outline" size="sm" @click="value = [...list, {}]"><Plus /> Add one</Button>
  </div>
  <textarea v-else-if="arg.kind === 'list'" :id="id" v-model="lines" :rows="Math.min(8, Math.max(2, list.length))" spellcheck="false" placeholder="One a line" :class="AREA" />
  <div v-else-if="arg.kind === 'map' && arg.item" class="space-y-1.5">
    <div v-for="k in keys" :key="k" class="grid grid-cols-[9rem_minmax(0,1fr)_auto] items-start gap-1.5 text-sm">
      <span class="pt-1 wrap-anywhere">{{ k }}</span>
      <TypedControl :model-value="rec[k] ?? null" :arg="{ ...arg.item, label: k }" @update:model-value="part(k, $event)" />
      <Button v-if="!arg.choices.includes(k)" type="button" variant="ghost" size="icon-xs" :aria-label="`Remove ${k}`" title="Remove" @click="value = Object.fromEntries(Object.entries(rec).filter(([x]) => x !== k))"><X /></Button>
    </div>
    <div v-if="!arg.choices.length" class="flex items-center gap-1.5">
      <input v-model="added" type="text" placeholder="Name of another" :aria-label="`Add to ${arg.label}`" :class="[FIELD, 'w-48']" @keydown.enter.prevent="addKey" />
      <Button type="button" variant="outline" size="sm" :disabled="!added.trim()" @click="addKey"><Plus /> Add</Button>
    </div>
  </div>
  <div v-else-if="arg.kind === 'record'" class="space-y-2">
    <label v-for="f in arg.fields" :key="f.name" class="block text-sm">
      <span class="mb-0.5 block text-xs font-medium">{{ f.label }}</span>
      <TypedControl :model-value="rec[f.name] ?? null" :arg="f" @update:model-value="part(f.name, $event)" />
      <span v-if="f.help" class="block text-xs text-muted-foreground">{{ f.help }}</span>
    </label>
  </div>
  <input v-else-if="arg.kind === 'file'" :id="id" type="file" class="block w-full text-sm file:mr-2 file:rounded-md file:border file:border-border file:bg-card file:px-2.5 file:py-1 file:text-[13px] file:font-medium" @change="value = ($event.target as HTMLInputElement).files?.[0] ?? null" />
  <span v-else-if="numeric(arg)" class="inline-flex items-center gap-2 text-sm">
    <input
      :id="id"
      :value="value ?? ''"
      type="number"
      :min="arg.min ?? arg.above ?? undefined"
      :max="arg.max ?? undefined"
      :step="arg.kind === 'int' ? 1 : 'any'"
      :aria-label="arg.label"
      :class="[FIELD, 'w-32']"
      @input="value = target($event) === '' ? null : Number(target($event))"
    />
    <span v-if="arg.unit" class="text-xs text-muted-foreground">{{ arg.unit }}</span>
  </span>
  <span v-else-if="arg.kind === 'time'" class="inline-flex items-center gap-1.5 text-xs text-muted-foreground">
    <input :id="id" v-model="time" type="datetime-local" :aria-label="`${arg.label}, UTC`" :class="[FIELD, 'text-foreground']" /> UTC
  </span>
  <textarea v-else-if="arg.long" :id="id" v-model="text" rows="2" :class="AREA" />
  <input v-else :id="id" v-model="text" :type="arg.secret ? 'password' : 'text'" :autocomplete="arg.secret ? 'new-password' : 'off'" spellcheck="false" :class="[FIELD, 'w-full']" />
</template>
