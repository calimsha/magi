<script setup lang="ts">
// The Targets tab: the targets the run works and all the hosts, each a segment with a route of its own
// (`routes/targets.ts`). The search goes along from one to the other. An archived engagement has the hosts alone.
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import HostsPart from '@/components/targets/HostsPart.vue'
import WorkedPart from '@/components/targets/WorkedPart.vue'
import { Segments } from '@/components/ui/list'
import { useCounts } from '@/lib/counts'
import { useEngagement } from '@/lib/engagement'
import { hostPath } from '@/lib/hosts'
import { targetPath } from '@/lib/targets'

const route = useRoute()
const { eng, frame } = useEngagement()
const { badges } = useCounts()
const archived = computed(() => frame.data.value?.archived)
const part = computed(() => (archived.value ? 'hosts' : (route.params.part as string)))
const open = computed(() => (part.value === route.params.part && typeof route.params.id === 'string' && route.params.id) || null)
const subs = computed(() => {
  const q = typeof route.query.q === 'string' && route.query.q ? `?q=${encodeURIComponent(route.query.q)}` : ''
  const hosts = { key: 'hosts', label: 'All hosts', to: hostPath(eng) + q }
  return archived.value ? [hosts] : [{ key: 'targets', label: 'Targets', to: targetPath(eng) + q }, hosts]
})
</script>

<template>
  <div class="mx-auto max-w-7xl px-3 pt-4 pb-12 sm:px-6 lg:px-10">
    <component :is="part === 'hosts' ? HostsPart : WorkedPart" v-if="frame.data.value" :open="open">
      <template #segments><Segments :subs="subs" :current="part" :counts="badges" class="mb-3" /></template>
    </component>
  </div>
</template>
