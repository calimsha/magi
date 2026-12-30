<script setup lang="ts">
// The Findings tab: what was found, what is claimed and not proved, what was ruled out and what ships, each a segment
// with a route of its own (`routes/findings.ts`).
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import ListPart from '@/components/findings/ListPart.vue'
import ReportPart from '@/components/findings/ReportPart.vue'
import { Segments } from '@/components/ui/list'
import { useCounts } from '@/lib/counts'
import { useEngagement } from '@/lib/engagement'

const route = useRoute()
const { eng } = useEngagement()
const { badges } = useCounts()
const base = `/e/${eng.type}/${eng.slug}/findings`

const PARTS = [
  { key: 'findings', label: 'Findings', to: base },
  { key: 'leads', label: 'Leads', to: `${base}/leads` },
  { key: 'dead-ends', label: 'Dead ends', to: `${base}/dead-ends` },
  { key: 'report', label: 'Report', to: `${base}/report` },
]
const param = (v: string | string[] | undefined) => (typeof v === 'string' && v ? v : null)
const part = computed(() => param(route.params.part) ?? 'findings')
const id = computed(() => param(route.params.id))
</script>

<template>
  <div class="mx-auto max-w-7xl px-3 pt-4 pb-12 sm:px-6 lg:px-10">
    <component :is="part === 'report' ? ReportPart : ListPart" :key="part" :part="part === 'report' ? undefined : part" :base="PARTS.find((p) => p.key === part)!.to" :open="id">
      <template #segments><Segments :subs="PARTS" :current="part" :counts="badges" class="mb-3" /></template>
    </component>
  </div>
</template>
