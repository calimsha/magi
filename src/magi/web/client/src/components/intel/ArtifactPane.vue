<script setup lang="ts">
// One artifact and what the query of its kind, the one a worker runs, reads of it. An entry on a host outside the scope
// is withheld and counted. The query lives in the URL (`?host=&text=&regex=`).
import { computed, watch } from 'vue'
import type { RouteLocationRaw } from 'vue-router'
import { Chip, Fact, Facts, FIELD, More, Pane } from '@/components/ui/list'
import type { ArtifactEntry, ArtifactSelected, ArtifactsModel } from '@/lib/activity'
import { useEngagement } from '@/lib/engagement'
import { stamp } from '@/lib/format'
import { readIntel } from '@/lib/intel'
import { usePages, type ServerPage } from '@/lib/paging'
import { useQueryFilter } from '@/lib/queryFilter'
import { fmtBytes } from '@/lib/system'

const props = defineProps<{ id: string; back: RouteLocationRaw }>()
const { eng, follow } = useEngagement()
const filter = useQueryFilter(['host', 'text', 'regex'], [])
const host = filter.bound('host')
const text = filter.bound('text')
const query = () => ({ host: filter.value('host'), text: filter.value('text'), regex: filter.value('regex') })

const NONE: ServerPage<ArtifactEntry> = { page: 1, pages: 1, size: 0, total: 0, rows: [] }
const read = usePages<ArtifactEntry, ServerPage<ArtifactEntry> & { selected: ArtifactSelected | null; reads?: string[] | null }>(async (page) => {
  const m = await readIntel<ArtifactsModel>(eng, 'artifacts', { artifact: props.id, ...query(), results_page: page > 1 ? page : undefined })
  const selected = m.artifacts.selected
  const got = selected?.results
  return { ...NONE, reads: m.reads, selected, page: got?.page ?? 1, rows: got?.rows ?? [] }
})
follow(read)
watch(
  () => JSON.stringify(query()),
  () => void read.restart(),
)
const shown = computed(() => read.data.value)
const a = computed(() => shown.value?.selected?.artifact)
const results = computed(() => shown.value?.selected?.results)
const sentence = computed(() => {
  const r = results.value
  const n = shown.value?.rows.length ?? 0
  if (!r) return ''
  const parts = [
    n ? `${n} ${r.total === null ? 'entries, more beyond' : `of ${r.total} entries`}` : 'No entry matches',
    r.withheld ? `${r.withheld} on hosts outside the scope withheld` : '',
  ]
  return parts.filter(Boolean).join(' · ')
})
</script>

<template>
  <Pane :title="a?.name || id.slice(0, 12)" :back="back" list="Artifacts">
    <template v-if="a" #meta>
      <Chip :tone="a.latest === null ? 'warn' : 'muted'">{{ a.kind }}</Chip>
      <Chip v-if="!results">purged</Chip>
      <span class="font-mono" :title="a.hash">{{ a.hash.slice(0, 12) }}</span>
    </template>
    <section v-if="read.error.value" class="text-sm text-bad">{{ read.error.value }}</section>
    <section v-else-if="!shown" class="text-sm text-muted-foreground">Loading…</section>
    <section v-else-if="!a" class="text-sm text-muted-foreground">The ledger holds no such artifact.</section>
    <template v-if="a">
      <section>
        <Facts>
          <Fact label="Covers">{{ a.covers.join(', ') || 'nothing in scope' }}</Fact>
          <Fact label="Holds">{{ a.count }} items, {{ fmtBytes(a.size) }}</Fact>
          <Fact label="Selected by">
            rules v{{ a.rules }}<template v-if="a.latest === null">; no kind of this build reads it</template><template v-else-if="a.rules < a.latest">; v{{ a.latest }} is in force</template>
          </Fact>
          <Fact v-if="a.recorded" label="Recorded">{{ stamp(a.recorded) }}</Fact>
          <Fact label="Source"><span class="font-mono text-[13px]">{{ a.source || 'not said' }}</span></Fact>
        </Facts>
      </section>
      <section v-if="!results" class="text-sm text-muted-foreground">This artifact was purged: its entries can no longer be read.</section>
      <section v-else class="space-y-2">
        <form class="flex flex-wrap items-center gap-2" role="search" aria-label="Read the artifact" @submit.prevent>
          <input v-model="host" type="search" placeholder="Host, domain or network" aria-label="Host, domain or network" :class="[FIELD, 'min-w-0 flex-1 basis-40']" />
          <input v-model="text" type="search" :placeholder="filter.value('regex') ? 'Pattern' : 'Text'" aria-label="Text or pattern of the entry" :class="[FIELD, 'min-w-0 flex-1 basis-40']" />
          <label class="inline-flex items-center gap-1.5 text-sm text-muted-foreground">
            <input type="checkbox" :checked="!!filter.value('regex')" @change="filter.set({ regex: ($event.target as HTMLInputElement).checked ? '1' : undefined })" />
            Pattern
          </label>
        </form>
        <p v-if="results.error" role="alert" class="text-sm text-bad">{{ results.error }}</p>
        <template v-else>
          <p class="text-xs text-muted-foreground" aria-live="polite">{{ sentence }}</p>
          <div v-if="shown?.rows.length" class="overflow-clip rounded-md border border-border">
            <ul class="divide-y divide-border">
              <li v-for="(e, i) in shown.rows" :key="`${i}-${e.at}`" class="px-3 py-1.5">
                <p class="flex flex-wrap gap-x-3 text-xs text-muted-foreground"><span class="font-mono wrap-anywhere">{{ e.host }}</span><span>{{ e.at }}</span></p>
                <p class="font-mono text-[13px] wrap-anywhere">{{ e.text }}</p>
              </li>
            </ul>
            <More v-if="results.more" @press="read.more">Show further entries</More>
          </div>
        </template>
      </section>
    </template>
  </Pane>
</template>
