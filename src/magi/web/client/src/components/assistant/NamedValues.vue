<script setup lang="ts">
// The arguments of an action, each by its name on the action's form, a directive's by the page's word for it.
import { Fact, Facts } from '@/components/ui/list'
import type { Candidate } from '@/lib/actions'
import type { Named } from '@/lib/assistant'
import type { Json } from '@/lib/types'
import { choice, word, type Vocabulary } from '@/lib/words'

/** `names`: what each argument may name, which gives an id its name. */
const props = defineProps<{ values: Named[]; names?: Record<string, Candidate[]> }>()

function said(name: string, v: Json): string {
  if (typeof v === 'boolean') return v ? 'yes' : 'no'
  if (v && typeof v === 'object') return Object.entries(v).flatMap(([k, x]) => (x ? [`${k}: ${said(k, x)}`] : [])).join(' · ')
  const id = String(v ?? '')
  const known = props.names?.[name]?.find((c) => c.value === id)?.label
  // only a value the page has a word for is replaced by it: any other text stands whole
  return known && known !== id ? `${known} (${id})` : word(name as Vocabulary, id) === id ? id : choice(name, id).label
}
</script>

<template>
  <Facts v-if="values.length">
    <Fact v-for="x in values" :key="x.name" :label="x.label ?? word('directive-argument', x.name)">
      <p v-for="(v, i) in Array.isArray(x.value) ? x.value : [x.value]" :key="i" class="wrap-anywhere whitespace-pre-wrap">{{ said(x.name, v) }}</p>
    </Fact>
  </Facts>
</template>
