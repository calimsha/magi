<script setup lang="ts">
// A card of settings saved as one registry `set`. The page holds the drafts, apart from the loaded model, and a refusal
// keeps every one.
import { computed, ref, useId } from 'vue'
import SaveBar from '@/components/settings/SaveBar.vue'
import SettingField from '@/components/settings/SettingField.vue'
import { act } from '@/lib/act'
import { useEngagement } from '@/lib/engagement'
import { edits, setArgs, type Drafts, type Row } from '@/lib/settings'
import type { Availability, Json } from '@/lib/types'
import { whyNot } from './helpers'

const props = defineProps<{
  title: string
  rows: Row[]
  drafts: Drafts
  a: Record<string, Availability>
}>()
const emit = defineEmits<{ edit: [row: Row, v: Json]; discard: [keys: string[]]; wrote: [keys: string[]] }>()

const { eng } = useEngagement()
const heading = useId()
const busy = ref(false)
const refused = ref('')

const changes = computed(() => edits(props.rows, props.drafts))
const keys = computed(() => props.rows.map((r) => r.key))

function give(row: Row, v: Json) {
  refused.value = ''
  emit('edit', row, v)
}
function discard() {
  refused.value = ''
  emit('discard', keys.value)
}

async function save() {
  if (!changes.value.length || busy.value) return
  const asks = props.rows.filter((r) => r.confirm && r.key in props.drafts).map((r) => r.key)
  busy.value = true
  refused.value = ''
  try {
    const r = await act(eng, 'set', setArgs(changes.value), {
      a: props.a.set,
      confirm: asks.length ? `Change ${asks.join(', ')}? This is deliberate.` : undefined,
    })
    if (r?.ok) emit('wrote', keys.value)
    else if (r) refused.value = r.message
    else refused.value = whyNot(props.a, 'set')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <section :aria-labelledby="heading" class="rounded-lg border border-border bg-card p-4">
    <h2 :id="heading" class="display mb-1 text-sm font-semibold text-muted-foreground">{{ title }}</h2>
    <div class="divide-y divide-border">
      <SettingField v-for="r in rows" :key="r.key" :row="r" :draft="drafts[r.key]" @edit="give(r, $event)" />
    </div>
    <slot />
    <p v-if="refused" role="alert" class="mt-3 text-sm text-bad">{{ refused }}</p>
    <SaveBar class="mt-4" :count="changes.length" :busy="busy" @save="save" @discard="discard" />
  </section>
</template>
