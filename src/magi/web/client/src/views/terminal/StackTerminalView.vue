<script setup lang="ts">
// The terminal of a container by its name (`/term/<container>`). The server admits a configured runner or the pod of an
// engagement, and no other container.
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import PodTerminal from './PodTerminal.vue'

const route = useRoute()
const source = computed(() => `/api/term/${encodeURIComponent(String(route.params.container))}`)
</script>

<template>
  <PodTerminal :key="source" :source="source" />
</template>
