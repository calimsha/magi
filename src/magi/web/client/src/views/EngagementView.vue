<script setup lang="ts">
// The page of an engagement: its header and the tab the route names. What the change stream says of the engagement goes
// to the tab's views through `lib/engagement.ts`.
import { onBeforeUnmount } from 'vue'
import { useRoute } from 'vue-router'
import EngagementHeader from '@/components/magi/EngagementHeader.vue'
import { engPath, get } from '@/lib/api'
import { provideEngagement } from '@/lib/engagement'
import { useResource } from '@/lib/live'
import { follow } from '@/lib/shell'
import type { Frame } from '@/lib/types'

const route = useRoute()
const eng = { type: String(route.params.type), slug: String(route.params.slug) }
const frame = useResource(() => get<Frame>(engPath(eng)))
const page = provideEngagement(eng, frame)

if (!eng.slug.includes('@')) {
  // an archived engagement is not followed, since no run writes to it
  const stop = follow(eng, (moved) => {
    page.tell(moved)
    if (moved.names.size) void frame.reload()
  })
  onBeforeUnmount(stop)
}
</script>

<template>
  <!-- `--frame` is the header's height, under which a page's sticky parts stop -->
  <div class="[--frame:calc(5.75rem+1px)]">
    <EngagementHeader />
    <div v-if="frame.error.value" class="mx-auto max-w-7xl px-6 py-8 text-bad lg:px-10">{{ frame.error.value }}</div>
    <RouterView v-else />
  </div>
</template>
