<script setup lang="ts">
// The debrief the ledger writes of the run, read only when it is opened.
import type { RouteLocationRaw } from 'vue-router'
import Markdown from '@/components/magi/Markdown.vue'
import { Pane } from '@/components/ui/list'
import { engPath, get } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import { useResource } from '@/lib/live'

defineProps<{ back: RouteLocationRaw }>()
const { eng, follow } = useEngagement()
const read = useResource(() => get<{ html: string }>(`${engPath(eng)}/tabs/findings`, { sub: 'debrief' }))
follow(read)
</script>

<template>
  <Pane title="Debrief" :back="back" list="Report">
    <template #meta>What the ledger says of the run now</template>
    <section>
      <p v-if="read.error.value" class="text-sm text-bad">{{ read.error.value }}</p>
      <Markdown v-if="read.data.value" :html="read.data.value.html" />
      <p v-else-if="!read.error.value" class="text-sm text-muted-foreground">Loading…</p>
    </section>
  </Pane>
</template>
