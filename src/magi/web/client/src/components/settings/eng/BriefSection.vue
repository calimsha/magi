<script setup lang="ts">
// Where each sentence of the brief went, in the brief's own order: the settings and the standing orders it became, the
// target, account, goal or endpoint it names, or nobody but the planner. How many went to nobody else stands first, then how
// many only name something.
import { computed, ref } from 'vue'
import { RouterLink } from 'vue-router'
import { Button } from '@/components/ui/button'
import { Chip } from '@/components/ui/list'
import { useEngagement } from '@/lib/engagement'
import { useResource } from '@/lib/live'
import { readBrief, said, type BriefLine, type BriefMark, type EngSettings, type Row } from '@/lib/settings'
import type { Control, Json } from '@/lib/types'
import { word } from '@/lib/words'

const props = defineProps<{ model: EngSettings }>()
const { eng, follow } = useEngagement()
const brief = useResource(() => readBrief(eng))
follow(brief)
defineExpose({ reload: brief.reload })

const b = computed(() => brief.data.value)
const read = computed(() => b.value?.state === 'read')
const sentences = computed(() => (b.value?.lines ?? []).filter((l) => !l.level))
const groups = computed(() => ({ alone: sentences.value.filter((l) => l.alone).length, names: sentences.value.filter((l) => l.names).length }))
const count = computed(() => {
  if (!sentences.value.length) return 'it holds nothing of yours yet'
  return groups.value.alone || groups.value.names ? b.value!.count : word('brief-state', b.value!.state)
})
const note = computed(() =>
  [
    !read.value && 'The next run start reads it, and then each sentence shows here where it went.',
    groups.value.alone > 0 && 'No other session knows what the planner alone reads. What one has to keep to belongs in a setting or a standing order.',
    groups.value.names > 0 && 'A sentence that only names something reaches no session in its words: see that none asks or forbids anything.',
  ]
    .filter(Boolean)
    .join(' '),
)

const only = ref<'alone' | 'names' | null>(null)
const group = computed(() => (only.value && groups.value[only.value] ? only.value : null))
/** The sentences shown, and of the headings those that stand over one. */
const lines = computed(() => {
  const out: BriefLine[] = []
  let under = 0 // the level below which a heading still stands over what is shown
  for (const l of [...(b.value?.lines ?? [])].reverse()) {
    if (l.level ? l.level < under || (l.marks.length && !group.value) : !group.value || l[group.value]) {
      out.push(l)
      under = l.level || Infinity
    }
  }
  return out.reverse()
})

const settings = computed(() => {
  const out = new Map<string, { row: Row; section: string }>()
  for (const g of props.model.groups) for (const row of g.cards.flatMap((c) => c.rows)) out.set(row.key, { row, section: g.id })
  return out
})
const entries = computed(() => new Set([...props.model.scope_in, ...props.model.scope_out].map((e) => e.value)))
function shown(m: BriefMark) {
  if (m.kind === 'scope') return { name: m.id || (m.lapsed ? 'What it names' : 'The engagement holds it'), to: entries.value.has(m.id) && { query: { sub: 'scope' } }, says: null }
  const at = settings.value.get(m.id)
  return m.kind === 'order'
    ? { name: `Standing order ${m.id}`, to: `/e/${eng.type}/${eng.slug}/notes#orders`, says: m.value }
    : {
        name: at?.row.control.label ?? m.id,
        to: at && { query: { sub: at.section }, hash: `#k-${m.id}` },
        says: m.value === null ? null : at ? inWords(at.row.control, m.value) : String(m.value),
      }
}
/** `said`, but for a list whose items give one pick each, which needs no label. */
function inWords(c: Control, v: Json): string {
  const picks = Array.isArray(v) ? v.flatMap((x) => (x && typeof x === 'object' ? [Object.entries(x)] : [])) : []
  const field = picks.length > 0 && picks.every((p) => p.length === 1) && c.item?.fields.find((f) => f.name === picks[0]![0]![0] && f.choices.length)
  return field ? picks.map((p) => said(field, p[0]![1] as Json)).join(', ') : said(c, v)
}
const readers = (m: BriefMark) => [word('brief-readers', m.readers), m.rows.join(', ')].filter(Boolean).join(' ')
</script>

<template>
  <p v-if="brief.error.value && !b" role="alert" class="text-sm text-bad">The brief could not be read: {{ brief.error.value }}</p>
  <details v-else-if="b" :open="groups.alone > 0" class="rounded-lg border border-border bg-card p-4">
    <summary class="cursor-pointer text-sm">
      <h2 class="inline font-semibold">Where the brief went:</h2> <span :class="groups.alone > 0 && 'font-medium text-warn'">{{ count }}</span>
      <Chip v-if="b.due" tone="warn" class="ml-2">read at the next run start</Chip>
    </summary>
    <template v-if="sentences.length">
      <p class="mt-3 text-sm text-muted-foreground">{{ note }}</p>
      <div v-if="groups.alone || groups.names" class="mt-3 flex flex-wrap gap-2" role="group" aria-label="Sentences shown">
        <Button size="sm" :variant="group ? 'outline' : 'secondary'" :aria-pressed="!group" @click="only = null">All {{ sentences.length }}</Button>
        <Button v-if="groups.alone" size="sm" :variant="group === 'alone' ? 'secondary' : 'outline'" :aria-pressed="group === 'alone'" @click="only = 'alone'"
          >The planner alone {{ groups.alone }}</Button
        >
        <Button v-if="groups.names" size="sm" :variant="group === 'names' ? 'secondary' : 'outline'" :aria-pressed="group === 'names'" @click="only = 'names'"
          >Only names something {{ groups.names }}</Button
        >
      </div>
      <div class="mt-3">
        <template v-for="(l, i) in lines" :key="i">
          <component
            :is="l.level ? 'h3' : 'div'"
            :class="[
              'grid gap-x-6 gap-y-1 border-l-3 py-2 pl-3 text-sm md:grid-cols-[minmax(0,1fr)_minmax(0,18rem)]',
              l.level ? 'mt-3 font-semibold' : 'border-t',
              l.level > 2 && 'text-muted-foreground',
              l.alone ? 'border-l-warn' : 'border-l-transparent',
            ]"
          >
            <span class="min-w-0 wrap-anywhere">{{ l.text }}</span>
            <span class="min-w-0 space-y-1 text-xs font-normal wrap-anywhere text-muted-foreground">
              <span v-for="m in l.marks" :key="m.kind + m.id" class="block">
                <template v-for="s in [shown(m)]" :key="s.name">
                  <RouterLink v-if="s.to" :to="s.to" class="font-medium text-primary hover:underline">{{ s.name }}</RouterLink>
                  <span v-else class="font-medium">{{ s.name }}</span>
                  <template v-if="m.lapsed">, {{ m.kind === 'scope' ? 'no longer in force' : word('brief-lapsed', m.lapsed) }}</template>
                  <template v-if="m.kind !== 'scope' && m.lapsed !== 'back'">, {{ readers(m) }}{{ m.held ? `; ${word('brief-held', m.held)}` : '' }}</template>
                  <span v-if="s.says" class="block">{{ s.says }}</span>
                </template>
              </span>
              <span v-if="l.alone" class="block text-warn">the planner alone</span>
            </span>
          </component>
        </template>
      </div>
    </template>
  </details>
</template>
