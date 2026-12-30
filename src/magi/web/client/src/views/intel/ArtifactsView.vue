<script setup lang="ts">
// Intel › Artifacts: the bulk tool output the harness kept whole (ADR-0033), by kind and newest first. After a purge of
// the evidence the list stays, and no artifact can be queried.
import { computed, watch } from 'vue'
import ArtifactPane from '@/components/intel/ArtifactPane.vue'
import { Groups, SearchBar, Split, type LineGroup } from '@/components/ui/list'
import type { ArtifactRow, ArtifactsModel, ArtifactsPage, IntelCounts } from '@/lib/activity'
import { useEngagement } from '@/lib/engagement'
import { plural, stamp } from '@/lib/format'
import { useGrouped } from '@/lib/grouped'
import { readIntel, useIntel } from '@/lib/intel'
import { useOpen, useQueryFilter } from '@/lib/queryFilter'
import { fmtBytes } from '@/lib/system'

const emit = defineEmits<{ counts: [counts: IntelCounts] }>()
const { eng } = useEngagement()
const filter = useQueryFilter(['cover'], [])
const cover = filter.bound('cover')
const read = useIntel(
  useGrouped<ArtifactRow, ArtifactsPage & Pick<ArtifactsModel, 'counts'>>(async (asked) => {
    const m = await readIntel<ArtifactsModel>(eng, 'artifacts', { cover: filter.value('cover'), ...asked })
    return { ...m, ...m.artifacts }
  }),
  (n) => emit('counts', n),
)
watch(
  () => filter.value('cover'),
  () => void read.restart(),
)
const m = computed(() => read.data.value)
const { open, to, back } = useOpen(['host', 'text', 'regex'])

const groups = computed<LineGroup[]>(() =>
  (m.value?.groups ?? []).map((g) => ({
    key: g.key,
    label: g.key,
    total: g.total,
    of: m.value!.tally[g.key] ?? g.total,
    left: g.left,
    open: true,
    lines: g.rows.map((a) => ({
      id: a.hash,
      name: a.name || a.hash.slice(0, 12),
      where: a.covers.join(', ') || 'nothing in scope',
      dot: 'bg-muted-foreground',
      says: a.kind,
      chips: [
        { text: plural(a.count, 'item'), tone: 'muted' },
        { text: fmtBytes(a.size), tone: 'muted' },
        ...(a.latest !== null && a.rules < a.latest ? [{ text: 'older rules', tone: 'warn' as const }] : []),
      ],
      end: a.recorded ? stamp(a.recorded).slice(5, 16) : '',
      mono: true,
    })),
  })),
)
</script>

<template>
  <Split :open="open">
    <template #above>
      <slot name="segments" />
      <p v-if="read.error.value" class="mb-3 text-sm text-bad">{{ read.error.value }}</p>
      <template v-if="m">
        <p class="text-sm font-semibold">{{ m.of ? `${plural(m.of, 'artifact')} kept whole.` : 'No artifact is held.' }}</p>
        <p class="mt-1 max-w-[80ch] text-[13px] text-muted-foreground">
          {{
            m.purged
              ? "Purged with the engagement's evidence: the stored files are gone, and what was selected from them stays in the ledger."
              : 'A bulk tool output, such as a URL list, is kept whole here once it is ingested. A line opens it with the query that reads it.'
          }}
        </p>
        <SearchBar v-if="m.of" v-model="cover" noun="artifact" find="A host or domain it covers" :total="m.total" :of="m.of" :filtered="!!filter.value('cover')" @clear="filter.clear()" />
      </template>
      <p v-else-if="!read.error.value" class="text-sm text-muted-foreground">Loading…</p>
    </template>
    <Groups v-if="groups.length" :groups="groups" :to="to" :current="open" @more="read.more" />
    <p v-else-if="m?.of" class="text-sm text-muted-foreground" role="status">No artifact matches.</p>
    <template #pane><ArtifactPane :id="open!" :key="open!" :back="back" /></template>
  </Split>
</template>
