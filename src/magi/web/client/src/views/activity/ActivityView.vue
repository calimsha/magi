<script setup lang="ts">
// The Activity tab: what the run does and did, a view each under `?sub=`. An archived engagement has only its events.
import { Segments } from '@/components/ui/list'
import { ACTIVITY_SUBS, useSubTab } from '@/lib/activity'
import { useEngagement } from '@/lib/engagement'
import EventsView from './EventsView.vue'
import FilesView from './FilesView.vue'
import LiveView from './LiveView.vue'
import WebView from './WebView.vue'

const { frame } = useEngagement()
const { subs, sub } = useSubTab(ACTIVITY_SUBS, () =>
  frame.data.value ? Object.keys(frame.data.value.subtabs.activity ?? {}) : undefined,
)
const VIEWS: Record<string, typeof LiveView> = { live: LiveView, files: FilesView, web: WebView, events: EventsView }
</script>

<template>
  <div class="mx-auto max-w-7xl px-6 pt-4 pb-12 lg:px-10">
    <!-- no view opens before the frame says which ones the engagement offers -->
    <component :is="VIEWS[sub]" v-if="frame.data.value">
      <template #segments><Segments :subs="subs" :current="sub" class="mb-3" /></template>
    </component>
  </div>
</template>
