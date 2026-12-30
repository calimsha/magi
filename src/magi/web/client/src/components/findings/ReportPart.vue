<script setup lang="ts">
// What ships: the report pages, the other versions of the report and the debrief, then the findings that the report's
// index lists instead of a report of their own.
import { ChevronRight } from '@lucide/vue'
import { computed, watch } from 'vue'
import { RouterLink, useRoute, type RouteLocationRaw } from 'vue-router'
import Action from '@/components/action/Action.vue'
import CutPane from '@/components/findings/CutPane.vue'
import DebriefPane from '@/components/findings/DebriefPane.vue'
import DocPane from '@/components/findings/DocPane.vue'
import { Chip, Groups, Split, type LineRow } from '@/components/ui/list'
import { engPath, get } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import { artifactName, CUTS, DEBRIEF, docParts, docPath, docState, findingPath, reviewWord, sevOf, type ReportsTab } from '@/lib/findings'
import { plural } from '@/lib/format'
import { useCut } from '@/lib/grouped'
import { useResource } from '@/lib/live'
import { word } from '@/lib/words'

const props = defineProps<{ base: string; open: string | null }>()
const route = useRoute()
const { eng, signals } = useEngagement()
const read = useResource(() => get<ReportsTab>(`${engPath(eng)}/tabs/findings`, { sub: 'deliverables' }))
watch(
  () => signals.write,
  () => void read.reload(),
)
const r = computed(() => read.data.value)

const { groups, more } = useCut(() => {
  if (!r.value) return []
  const line = (id: string, name: string, where: string, dot = 'bg-muted-foreground', says = ''): LineRow => ({ id, name, where, dot, says, chips: [], end: '' })
  const DOT = { ok: 'bg-ok', warn: 'bg-warn', bad: 'bg-bad', muted: 'bg-muted-foreground' }
  const pages = r.value.docs.map((d) => {
    const at = docState(d)
    return { ...line(d.name, docParts(d.name).file, d.finding ? `${d.finding.id} ${d.finding.title}` : docParts(d.name).dir, DOT[at.tone], at.text), chips: [at] }
  })
  const cuts = r.value.renders.map((c) => line(CUTS + c.name, c.name, CUTS, undefined, 'another version'))
  return [
    { key: 'pages', label: 'Report pages', lines: pages },
    { key: 'cuts', label: 'Other versions of the report', lines: cuts },
    { key: DEBRIEF, label: 'Debrief', lines: [line(DEBRIEF, 'The run as the ledger tells it', '', undefined, 'debrief')] },
  ]
})

const sentence = computed(() => {
  const docs = r.value?.docs ?? []
  if (!docs.length) return 'No report page yet.'
  const accepted = docs.filter((d) => d.review?.verdict === 'accept').length
  return `${plural(docs.length, 'report page')}: ${accepted} accepted by review, ${docs.filter((d) => d.host).length} promoted to the engagement folder.`
})
const to = (id: string): RouteLocationRaw => docPath(eng, id)
const SUMMARY = 'flex cursor-pointer list-none items-center gap-1.5 py-1.5 text-muted-foreground hover:text-foreground'
</script>

<template>
  <Split :open="open">
    <template #above>
      <slot name="segments" />
      <p v-if="read.error.value" class="mb-3 text-sm text-bad">{{ read.error.value }}</p>
      <p v-if="r" class="mb-3 max-w-[80ch] text-sm font-semibold">{{ sentence }}</p>
      <p v-else-if="!read.error.value" class="text-sm text-muted-foreground">Loading…</p>
    </template>

    <div v-if="r" class="space-y-3 text-sm">
      <Groups :groups="groups" :to="to" :current="open" @more="more" />
      <Action v-if="r.a['report-render']" :action="r.a['report-render']" :given="{}" @done="read.reload()" />
      <div>
        <details v-if="r.reviews.length" class="group">
          <summary :class="SUMMARY"><ChevronRight class="size-4 group-open:rotate-90" /> Review rounds ({{ r.reviews.length }})</summary>
          <ul class="divide-y divide-border rounded-lg border border-border bg-card">
            <li v-for="(x, i) in r.reviews" :key="i" class="px-3 py-2 wrap-anywhere">
              <span class="font-mono text-[13px]">{{ artifactName(x.artifact) }}</span> round {{ x.round }}: {{ reviewWord(x.verdict).text }}
              <span class="text-xs text-muted-foreground">{{ x.author || '-' }} · {{ x.reviewer || '-' }}</span>
              <p v-if="x.note" class="text-muted-foreground">{{ x.note }}</p>
            </li>
          </ul>
        </details>
        <details v-if="r.appendix.length" class="group">
          <summary :class="SUMMARY"><ChevronRight class="size-4 group-open:rotate-90" /> Findings the index lists, with no report of their own ({{ r.appendix.length }})</summary>
          <ul class="divide-y divide-border rounded-lg border border-border bg-card">
            <li v-for="f in r.appendix" :key="f.id">
              <RouterLink :to="findingPath(eng, f.id)" class="flex min-h-10 flex-wrap items-center gap-x-3 gap-y-1 px-3 py-1.5 hover:bg-muted/55">
                <Chip :tone="sevOf(f.severity)">{{ word('severity', sevOf(f.severity)) }}</Chip><span class="text-xs text-muted-foreground">{{ f.id }}</span><span class="min-w-0 flex-1 wrap-anywhere">{{ f.title }}</span>
              </RouterLink>
            </li>
          </ul>
        </details>
        <details class="group">
          <summary :class="SUMMARY"><ChevronRight class="size-4 group-open:rotate-90" /> About this set</summary>
          <p class="max-w-[80ch] text-[13px] text-muted-foreground">
            <template v-if="r.shape">Report set: <code class="font-mono">{{ r.shape }}</code>. </template>
            Promoted pages land in the engagement folder at close-out; drafts are read from the pod.
            <template v-if="r.per_finding">
              One report per accepted finding rated {{ r.per_finding.min_severity }} or above, for {{ r.per_finding.platform }}. Other accepted
              findings, and any the reporter judges ineligible, go in the index appendix.
            </template>
          </p>
        </details>
      </div>
    </div>

    <template #pane>
      <DebriefPane v-if="open === DEBRIEF" :back="props.base" />
      <CutPane v-else-if="open!.startsWith(CUTS)" :key="open!" :name="open!.slice(CUTS.length)" :back="props.base" />
      <DocPane v-else-if="r" :key="`${open} page`" :name="open!" :draft="route.query.draft === '1'" :reports="r" :back="props.base" />
    </template>
  </Split>
</template>
