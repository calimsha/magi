<script setup lang="ts">
// The Intel tab: what the run learned, what it left on the targets and the journal's notes, a view each under `?sub=`.
// The components are offered once the map holds some.
import { computed, ref } from 'vue'
import { Segments } from '@/components/ui/list'
import { INTEL_SUBS, useSubTab, type IntelCounts } from '@/lib/activity'
import { useEngagement } from '@/lib/engagement'
import AccessView from './AccessView.vue'
import ArtifactsView from './ArtifactsView.vue'
import ChainView from './ChainView.vue'
import ComponentsView from './ComponentsView.vue'
import CredsView from './CredsView.vue'
import NotesView from './NotesView.vue'
import OpsView from './OpsView.vue'

const { frame } = useEngagement()
const { subs, sub } = useSubTab(INTEL_SUBS, () => (frame.data.value ? Object.keys(frame.data.value.subtabs.intel ?? {}) : undefined))
const VIEWS: Record<string, typeof CredsView> = { chain: ChainView, creds: CredsView, access: AccessView, artifacts: ArtifactsView, ops: OpsView, notes: NotesView, components: ComponentsView }
const counts = ref<IntelCounts>()
const shown = computed(() => subs.value.filter((s) => s.key !== 'components' || sub.value === s.key || counts.value?.components))
</script>

<template>
  <div class="mx-auto max-w-7xl px-6 pt-4 pb-12 lg:px-10">
    <component :is="VIEWS[sub]" v-if="frame.data.value" :key="sub" @counts="counts = $event">
      <template #segments><Segments :subs="shown" :current="sub" :counts="counts" class="mb-3" /></template>
    </component>
  </div>
</template>
