<script setup lang="ts">
// Intel › Components: the components on the map of a code audit, in the map's order.
import { computed } from 'vue'
import ComponentPane from '@/components/intel/ComponentPane.vue'
import { Lines, Split, type LineRow } from '@/components/ui/list'
import type { ComponentLine, ComponentsModel, IntelCounts } from '@/lib/activity'
import { useEngagement } from '@/lib/engagement'
import { plural } from '@/lib/format'
import { readIntel, useIntel } from '@/lib/intel'
import { usePages, type ServerPage } from '@/lib/paging'
import { useOpen } from '@/lib/queryFilter'

const emit = defineEmits<{ counts: [counts: IntelCounts] }>()
const { eng } = useEngagement()
const read = useIntel(
  usePages<ComponentLine, ComponentsModel & ServerPage<ComponentLine>>(async (page) => {
    const m = await readIntel<ComponentsModel>(eng, 'components', { page: page > 1 ? page : undefined })
    return { ...m, ...m.components }
  }),
  (n) => emit('counts', n),
)
const { open, to, back } = useOpen()
const lines = computed<LineRow[]>(() =>
  (read.data.value?.rows ?? []).map((c) => ({
    id: c.path,
    name: c.path,
    where: [c.language, c.kind].filter(Boolean).join(' '),
    dot: 'bg-muted-foreground',
    says: 'Component',
    chips: [
      ...(c.entrypoints ? [{ text: plural(c.entrypoints, 'entry point'), tone: 'muted' as const }] : []),
      ...(c.facts ? [{ text: plural(c.facts, 'fact'), tone: 'muted' as const }] : []),
    ],
    end: '',
    mono: true,
  })),
)
</script>

<template>
  <Split :open="open">
    <template #above>
      <slot name="segments" />
      <p v-if="read.error.value" class="mb-3 text-sm text-bad">{{ read.error.value }}</p>
      <p v-if="read.data.value" class="mb-3 text-sm font-semibold">
        {{ read.data.value.total ? `${plural(read.data.value.total, 'component')} on the map.` : 'No component is on the map.' }}
      </p>
      <p v-else-if="!read.error.value" class="text-sm text-muted-foreground">Loading…</p>
    </template>
    <Lines v-if="lines.length" :lines="lines" :to="to" :current="open" :more="read.left.value ? `Show more of the ${read.left.value} left` : undefined" @more="read.more" />
    <template #pane><ComponentPane :id="open!" :key="open!" :back="back" /></template>
  </Split>
</template>
