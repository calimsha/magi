<script setup lang="ts">
// The request and the answer of one exchange side by side. The line of the answer that holds `marker` is marked. An
// exchange never changes, so it is read once.
import { computed } from 'vue'
import type { ExchangeModel, WebMessage } from '@/lib/activity'
import { engPath, get } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import { useResource } from '@/lib/live'

const props = defineProps<{ id: string; marker?: string }>()
const { eng } = useEngagement()
const { data, error } = useResource(() => get<ExchangeModel>(`${engPath(eng)}/frags/exchange`, { id: props.id, q: props.marker }))
defineExpose({ data })

/** `text` cut into what stands before, in and after the line of the marker. */
function around(text: string): [string, string, string] {
  const at = props.marker ? text.indexOf(props.marker) : -1
  if (at < 0) return [text, '', '']
  const from = text.lastIndexOf('\n', at) + 1
  const next = text.indexOf('\n', at)
  const to = next < 0 ? text.length : next
  return [text.slice(0, from), text.slice(from, to), text.slice(to)]
}
const sides = computed(() => {
  const m = data.value
  const side = (name: string, x: WebMessage, marked: boolean) => {
    const text = `${x.head}\n\n${x.body}`.trimEnd()
    return { name, note: x.note, text: marked ? around(text) : [text, '', ''] }
  }
  return m?.asked ? [side('Request', m.asked, false), ...(m.answer ? [side('Answer', m.answer, true)] : [])] : []
})
</script>

<template>
  <p v-if="error ?? data?.error" class="text-sm wrap-anywhere text-muted-foreground">{{ error ?? data?.error }}</p>
  <p v-else-if="!data" class="text-sm text-muted-foreground">Reading the exchange…</p>
  <div v-else class="@container space-y-2">
    <div class="grid gap-3 @3xl:grid-cols-2">
      <figure v-for="s in sides" :key="s.name" class="min-w-0">
        <figcaption class="mb-1 text-xs font-semibold text-muted-foreground">{{ s.name }}</figcaption>
        <pre
          tabindex="0"
          class="max-h-[60vh] overflow-auto rounded-md border border-border p-2 font-mono text-xs leading-relaxed wrap-anywhere whitespace-pre-wrap focus-visible:outline-2 focus-visible:outline-ring"
          >{{ s.text[0] }}<mark v-if="s.text[1]" class="bg-accent font-semibold text-foreground">{{ s.text[1] }}</mark>{{ s.text[2] }}</pre
        >
        <p v-if="s.note" class="mt-1 text-xs wrap-anywhere text-muted-foreground">{{ s.note }}</p>
      </figure>
    </div>
    <p v-if="!data.answer" class="text-xs text-muted-foreground">No answer is kept.</p>
  </div>
</template>
