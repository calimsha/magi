<script setup lang="ts">
// The terminal of the engagement's pod (`/e/<type>/<slug>/terminal`).
import { engPath } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import PodTerminal from './PodTerminal.vue'

const { eng } = useEngagement()
</script>

<template>
  <PodTerminal :source="`${engPath(eng)}/terminal`" />
</template>
