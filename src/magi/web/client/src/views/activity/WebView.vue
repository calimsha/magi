<script setup lang="ts">
// Activity › Web: what the pod asked of the web, as its gateway recorded it, newest first. The server parses the filter
// (`Filter` of `exec/web_history.py`): the box's words, and the method, status and verdict as `<word>=<value>`.
import { computed, watch } from 'vue'
import ExchangePane from '@/components/activity/ExchangePane.vue'
import { FIELD, Lines, SearchBar, Split, type LineRow } from '@/components/ui/list'
import { webStanding, type WebLine, type WebModel } from '@/lib/activity'
import { engPath, get } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import { stamp } from '@/lib/format'
import { useHistory } from '@/lib/paging'
import { useOpen, useQueryFilter } from '@/lib/queryFilter'
import { fmtBytes } from '@/lib/system'
import { word } from '@/lib/words'

const { eng, signals } = useEngagement()
const filter = useQueryFilter(['text', 'host', 'method', 'status', 'verdict'], [])
const { open, to, back } = useOpen()
const text = filter.bound('text')
const host = filter.bound('host')
const asked = () => ({
  host: filter.value('host'),
  q: [filter.value('text'), ...(['method', 'status', 'verdict'] as const).map((k) => filter.value(k) && `${k}=${filter.value(k)}`)].filter(Boolean).join(' ') || undefined,
})
const filtered = computed(() => Object.values(asked()).some(Boolean))

type Row = WebLine & { seq: string }
const web = useHistory<Row, Omit<WebModel, 'rows'> & { rows: Row[] }>(async (before) => {
  const m = await get<WebModel>(`${engPath(eng)}/frags/web`, { ...asked(), before })
  return { ...m, rows: m.rows.map((r) => ({ ...r, seq: r.id })) }
})
watch(
  () => JSON.stringify(asked()),
  () => void web.restart(),
)
watch(
  () => signals.tick,
  () => void web.reload(),
)

const CHOICES = [
  { key: 'method', any: 'Any method', of: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].map((v) => ({ v, says: v })) },
  { key: 'status', any: 'Any status', of: ['2', '3', '4', '5'].map((v) => ({ v, says: `${v}xx` })) },
  { key: 'verdict', any: 'Any verdict', of: ['open', 'would refuse', 'refused'].map((v) => ({ v: v.split(' ')[0]!, says: word('web-verdict', v) })) },
] as const

const dot = (r: WebLine) => (r.verdict !== 'open' ? 'bg-warn' : r.status >= 500 ? 'bg-bad' : r.status >= 200 && r.status < 300 ? 'bg-ok' : 'bg-muted-foreground')
const sender = (r: WebLine) => (r.jobs.length === 1 ? `job ${r.jobs[0]!.id}` : r.jobs.length ? `one of ${r.jobs.map((j) => j.id).join(', ')}` : 'no job')
const lines = computed<LineRow[]>(() =>
  (web.data.value?.rows ?? []).map((r) => ({
    id: r.id,
    name: `${r.method} ${r.address}`.trim(),
    where: sender(r),
    dot: dot(r),
    says: word('web-how', r.how),
    chips: [
      ...(r.verdict === 'open' ? [] : [{ text: word('web-verdict', r.verdict), tone: 'warn' as const }]),
      { text: r.how === 'splice' ? 'closed' : String(r.status || 'no answer'), tone: 'muted' },
      { text: fmtBytes(r.got), tone: 'muted' },
    ],
    end: stamp(r.at).slice(5),
    mono: true,
  })),
)
const error = computed(() => web.error.value ?? web.data.value?.error)
</script>

<template>
  <Split :open="open">
    <template #above>
      <slot name="segments" />
      <p v-if="web.data.value" class="max-w-[90ch] text-[13px] text-muted-foreground">{{ webStanding(web.data.value) }}</p>
      <SearchBar v-model="text" noun="request" find="A part of the path, or job=<id>" :filtered="filtered" @clear="filter.clear()">
        <input v-model="host" type="search" placeholder="Host, domain or network" aria-label="Host, domain or network" :class="[FIELD, 'w-52']" />
        <select v-for="c in CHOICES" :key="c.key" :aria-label="c.any" :class="FIELD" @change="filter.set({ [c.key]: ($event.target as HTMLSelectElement).value })">
          <option value="" :selected="!filter.value(c.key)">{{ c.any }}</option>
          <option v-for="o in c.of" :key="o.v" :value="o.v" :selected="o.v === filter.value(c.key)">{{ o.says }}</option>
        </select>
      </SearchBar>
      <p v-if="error" class="mb-3 text-sm text-bad">{{ error }}</p>
    </template>

    <p v-if="!lines.length && !error" class="mb-3 text-sm text-muted-foreground" role="status">
      {{ !web.data.value ? 'Reading the history…' : web.data.value.more ? 'No request matches so far.' : 'No request matches.' }}
    </p>
    <Lines v-if="lines.length || web.data.value?.more" :lines="lines" :to="to" :current="open" :more="web.data.value?.more ? 'Show older requests' : undefined" @more="web.more" />
    <p v-if="web.data.value?.back_to" class="mt-2 text-[13px] text-muted-foreground">Read back to {{ stamp(web.data.value.back_to) }}.</p>

    <template #pane><ExchangePane :id="open!" :key="open!" :back="back" /></template>
  </Split>
</template>
