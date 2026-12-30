<script setup lang="ts">
// Another version of the report: its Markdown as the server rendered and sanitised it.
import { watch } from 'vue'
import type { RouteLocationRaw } from 'vue-router'
import Markdown from '@/components/magi/Markdown.vue'
import { Pane } from '@/components/ui/list'
import { engPath, get } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import type { RenderDetail } from '@/lib/findings'
import { useResource } from '@/lib/live'

const props = defineProps<{ name: string; back: RouteLocationRaw }>()
const { eng, signals } = useEngagement()
const cut = useResource(() => get<RenderDetail>(`${engPath(eng)}/renders/${encodeURIComponent(props.name)}`))
watch(() => signals.write, () => void cut.reload())
</script>

<template>
  <Pane :title="name" :back="back" list="Report">
    <template #meta>Another version of the report</template>
    <section>
      <p v-if="cut.error.value" class="text-sm text-bad">{{ cut.error.value }}</p>
      <Markdown v-else-if="cut.data.value" :html="cut.data.value.html" />
      <p v-else class="text-sm text-muted-foreground">Loading…</p>
    </section>
  </Pane>
</template>
