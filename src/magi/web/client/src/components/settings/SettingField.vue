<script setup lang="ts">
// A value of a settings page, an engagement's or harness.yaml's, with the box that leaves it to its default and, in
// words, where the value comes from.
import { computed, useId } from 'vue'
import TypedControl from '@/components/action/TypedControl.vue'
import { boundsOf, type Value } from '@/lib/actions'
import { said, type Row } from '@/lib/settings'
import type { Json } from '@/lib/types'
import { cn } from '@/lib/utils'
import { word } from '@/lib/words'

/** `draft`: what the operator gave it, null for its default, none while untouched. */
const props = defineProps<{ row: Row; draft?: Json; problems?: string[] }>()
const emit = defineEmits<{ edit: [v: Json] }>()

const FEW = 3
const id = useId()
const c = computed(() => props.row.control)
const dirty = computed(() => props.draft !== undefined)
const own = computed(() => (props.draft === undefined ? props.row.set : props.draft !== null))
const value = computed<Value>({
  get: () => (props.draft === undefined ? props.row.value : (props.draft ?? props.row.default)),
  set: (v) => emit('edit', v as Json),
})
/** The default as its box names it: a long list by its count, whole on hover. */
const standard = computed(() => {
  const all = said(c.value, props.row.default)
  const n = Array.isArray(props.row.default) ? props.row.default.length : 0
  const of = c.value.choices.length + props.row.candidates.length
  return n > FEW ? { says: `${n} of ${of || 'them'}`, all } : { says: all }
})
const from = computed(() => {
  if (dirty.value) return 'Not saved yet'
  const where = word('setting-origin', props.row.set ? 'engagement' : props.row.origin)
  const m = props.row.mark
  if (!m) return where
  return `${where} · ${word('setting-taken', m.taken)}${m.unread?.length ? `, nor do the sessions ${m.unread.join(', ')}` : ''}`
})
const more = computed(() => [boundsOf(c.value), props.row.note, props.row.confirm && 'Changing it asks you to confirm.'].filter(Boolean).join(' · '))
</script>

<template>
  <div :id="`k-${row.key}`" :class="cn('grid grid-cols-[minmax(0,1fr)_minmax(0,1.3fr)] gap-x-8 py-3', dirty && 'bg-primary/5')">
    <div class="min-w-0">
      <label :for="id" class="text-sm font-medium">{{ c.label }}</label>
      <p v-if="c.help" class="mt-0.5 text-xs text-muted-foreground">{{ c.help }}</p>
      <p v-if="more" class="mt-0.5 text-xs text-muted-foreground">{{ more }}</p>
      <p class="mt-0.5 font-mono text-xs wrap-anywhere text-faint">{{ row.key }}</p>
    </div>
    <div class="min-w-0 space-y-1.5">
      <TypedControl :id="id" v-model="value" :arg="c" :candidates="row.candidates" :standard="row.default" />
      <p class="flex flex-wrap items-baseline gap-x-4 gap-y-1 text-xs text-muted-foreground">
        <label v-if="!c.required" class="flex min-w-0 items-start gap-1.5">
          <input type="checkbox" :checked="!own" :disabled="!own && row.default === null" @change="emit('edit', own ? null : row.default)" />
          <span class="wrap-anywhere" :title="standard.all">use the default ({{ standard.says }})</span>
        </label>
        <span :class="dirty && 'font-medium text-primary'">{{ from }}</span>
      </p>
      <p v-if="row.warn" class="text-xs text-warn">{{ row.warn }}</p>
      <p v-for="p in problems" :key="p" role="alert" class="text-xs wrap-anywhere text-bad">{{ p }}</p>
    </div>
  </div>
</template>
